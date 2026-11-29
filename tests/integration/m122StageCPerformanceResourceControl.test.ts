import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanContext, Scanner, ScannerOutput } from '../../src/core/engine/scanContext';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScannerCategory } from '../../src/core/findings/finding';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeControlledScanner(
  id: ScannerCategory,
  impl: (ctx: ScanContext) => Promise<ScannerOutput>
): Scanner {
  return {
    id,
    name: `Mock ${id}`,
    version: '1.2.0',
    supportedExtensions: ['.ts'],
    scan: impl,
  };
}

describe('M12.2 Stage C — Performance, Scalability & Resource Control', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function createRepo(name: string): string {
    const dir = makeTempDir(`securetrail-m122-c-${name}-`);
    tempDirs.push(dir);
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name }));
    fs.writeFileSync(path.join(dir, 'index.ts'), 'export const ok = true;\n');
    return dir;
  }

  it('enforces bounded scanner concurrency and queue backpressure', async () => {
    const root = createRepo('concurrency');
    const registry = new ScannerRegistry();
    let inFlight = 0;
    let maxInFlight = 0;
    const started: string[] = [];

    const makeDelayed = (id: ScannerCategory) =>
      makeControlledScanner(id, async () => {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        started.push(id);
        await new Promise((r) => setTimeout(r, 30));
        inFlight--;
        return { findings: [] };
      });

    registry.register(makeDelayed('secrets'));
    registry.register(makeDelayed('dependencies'));
    registry.register(makeDelayed('environment'));
    registry.register(makeDelayed('sast'));

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['secrets', 'dependencies', 'environment', 'sast'],
      configOverrides: { concurrency: 2 },
      offline: true,
    });

    expect(maxInFlight).toBeLessThanOrEqual(2);
    expect(started).toHaveLength(4);
    expect(report.overallStatus).toBe('success');
  });

  it('cancels queued scanners before they start when parent AbortSignal aborts', async () => {
    const root = createRepo('queue-cancel');
    const registry = new ScannerRegistry();
    const controller = new AbortController();
    let queuedStarted = false;

    registry.register(
      makeControlledScanner('secrets', async () => {
        controller.abort();
        return { findings: [] };
      })
    );
    registry.register(
      makeControlledScanner('sast', async () => {
        queuedStarted = true;
        return { findings: [] };
      })
    );

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['secrets', 'sast'],
      configOverrides: { concurrency: 1 },
      abortSignal: controller.signal,
      offline: true,
    });

    expect(queuedStarted).toBe(false);
    expect(report.scanners.find((s) => s.scannerId === 'sast')?.status).toBe('cancelled');
    expect(report.coverage?.isComplete).toBe(false);
  });

  it('preserves partial findings on cancellation and ignores late findings after abort', async () => {
    const root = createRepo('cancel-mid-scan');
    const registry = new ScannerRegistry();
    const controller = new AbortController();

    registry.register(
      makeControlledScanner('secrets', async (ctx) => {
        ctx.onPartialFinding?.({
          ruleId: 'SEC-TEST-001',
          scanner: 'secrets',
          title: 'Early finding',
          description: 'Emitted before abort',
          severity: 'high',
          confidence: 'high',
          location: { file: 'index.ts', startLine: 1 },
          remediation: 'Remove secret',
        });
        controller.abort();
        // Late finding after abort must be ignored by engine sink
        ctx.onPartialFinding?.({
          ruleId: 'SEC-TEST-002',
          scanner: 'secrets',
          title: 'Late finding',
          description: 'Emitted after abort',
          severity: 'high',
          confidence: 'high',
          location: { file: 'index.ts', startLine: 1 },
          remediation: 'Remove secret',
        });
        await new Promise((r) => setTimeout(r, 40));
        return { findings: [] };
      })
    );

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['secrets'],
      abortSignal: controller.signal,
      offline: true,
    });

    expect(report.scanners[0].status).toBe('cancelled');
    expect(report.findings.some((f) => f.ruleId === 'SEC-TEST-001')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'SEC-TEST-002')).toBe(false);
  });

  it('handles timeout under concurrent load, preserves partial findings, and avoids unhandled rejections', async () => {
    const root = createRepo('timeout-concurrent');
    const registry = new ScannerRegistry();
    let unhandledCount = 0;
    const onUnhandled = () => {
      unhandledCount++;
    };
    process.on('unhandledRejection', onUnhandled);

    try {
      registry.register(
        makeControlledScanner('secrets', async () => ({
          findings: [
            {
              ruleId: 'SEC-FAST-001',
              scanner: 'secrets',
              title: 'Fast finding',
              description: 'From fast scanner',
              severity: 'medium',
              confidence: 'high',
              location: { file: 'index.ts', startLine: 1 },
              remediation: 'Remove secret',
            },
          ],
        }))
      );

      registry.register(
        makeControlledScanner('sast', async (ctx) => {
          ctx.onPartialFinding?.({
            ruleId: 'SAST-PARTIAL-001',
            scanner: 'sast',
            title: 'Partial SAST finding',
            description: 'Before timeout',
            severity: 'high',
            confidence: 'high',
            location: { file: 'index.ts', startLine: 1 },
            remediation: 'Fix issue',
          });
          await new Promise((_, reject) => setTimeout(() => reject(new Error('late failure')), 80));
          return { findings: [] };
        })
      );

      const engine = new ScanEngine(registry);
      const report = await engine.run({
        root,
        scanners: ['secrets', 'sast'],
        configOverrides: { concurrency: 2, scannerTimeoutMs: 30 },
        offline: true,
      });

      await new Promise((r) => setTimeout(r, 90));

      expect(unhandledCount).toBe(0);
      expect(report.scanners.find((s) => s.scannerId === 'secrets')?.status).toBe('success');
      expect(report.scanners.find((s) => s.scannerId === 'sast')?.status).toBe('timedOut');
      expect(report.findings.some((f) => f.ruleId === 'SEC-FAST-001')).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SAST-PARTIAL-001')).toBe(true);
      expect(report.overallStatus).toBe('partial');
      expect(report.coverage?.isComplete).toBe(false);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });

  it('clears sharedCache after completed or failing scans and respects maxFileSizeBytes', async () => {
    const root = createRepo('cache-cleanup-and-oversize');
    fs.writeFileSync(path.join(root, 'big.ts'), 'export const big = "' + 'a'.repeat(5000) + '";\n');

    let capturedCache: ScanContext['sharedCache'];
    const registry = new ScannerRegistry();
    registry.register(
      makeControlledScanner('secrets', async (ctx) => {
        capturedCache = ctx.sharedCache;
        ctx.sharedCache?.astCache.set('dummy', {
          ast: {},
          lines: [],
          nodeCount: 1,
          maxDepth: 1,
          parseErrors: [],
          hasMaterialParseErrors: false,
        });
        return { findings: [] };
      })
    );

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['secrets'],
      configOverrides: { maxFileSizeBytes: 1024 },
      offline: true,
    });

    expect(capturedCache).toBeDefined();
    expect(capturedCache!.astCache.size).toBe(0);
    expect(capturedCache!.pathCache.dirRealpaths.size).toBe(0);
    expect(capturedCache!.pathCache.rootRealpaths.size).toBe(0);
    expect(report.coverage?.oversizedFilesSkipped).toBe(1);
    expect(report.coverage?.isComplete).toBe(false);
  });

  it('produces identical findings across repeated runs and between standalone vs --all', async () => {
    const root = createRepo('deterministic-repeated');
    const ghTok = ['ghp_', 'StageCDeterministic9876543210AbCdEfG'].join('');
    fs.writeFileSync(path.join(root, '.env'), 'export API_KEY="synth_stagec_key_987654"\nAPP_PORT=3000\n');
    fs.writeFileSync(
      path.join(root, 'app.ts'),
      `export const tok = "${ghTok}";\nexport const port = process.env.MISSING_PORT || "8080";\n`
    );

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const envOnly = await engine.run({ root, scanners: ['environment'], offline: true });
    const secOnly = await engine.run({ root, scanners: ['secrets'], offline: true });
    const run1 = await engine.run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
    });
    const run2 = await engine.run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
    });

    const fps1 = run1.findings.map((f) => f.fingerprint).sort();
    const fps2 = run2.findings.map((f) => f.fingerprint).sort();
    expect(fps1).toEqual(fps2);

    const allEnvFps = run1.findings.filter((f) => f.scanner === 'environment').map((f) => f.fingerprint).sort();
    const standaloneEnvFps = envOnly.findings.map((f) => f.fingerprint).sort();
    expect(allEnvFps).toEqual(standaloneEnvFps);

    const allSecFps = run1.findings.filter((f) => f.scanner === 'secrets').map((f) => f.fingerprint).sort();
    const standaloneSecFps = secOnly.findings.map((f) => f.fingerprint).sort();
    expect(allSecFps).toEqual(standaloneSecFps);
  });
});
