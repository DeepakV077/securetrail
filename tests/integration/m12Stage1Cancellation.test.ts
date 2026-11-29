// tests/integration/m12Stage1Cancellation.test.ts
// M12 Stage 1: Scanner Reliability, Cooperative Cancellation, Findings Preservation & Status Reporting

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawnSync } from 'child_process';
import { ScanContext, Scanner, ScannerOutput } from '../../src/core/engine/scanContext';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { RawFinding } from '../../src/core/findings/finding';
import { ReportingEngine } from '../../src/reporting';
import { OsvProvider } from '../../src/scanners/dependencies/providers/osvProvider';
import { SECURETRAIL_VERSION } from '../../src/core/version';

function makeTempProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s1-'));
  fs.writeFileSync(path.join(dir, 'index.ts'), 'export const ok = true;\n', 'utf8');
  return dir;
}

function makeRawFinding(ruleId: string, file: string, line = 1): RawFinding {
  return {
    ruleId,
    scanner: 'secrets',
    title: `Finding ${ruleId}`,
    description: `Synthetic finding ${ruleId}`,
    severity: 'high',
    confidence: 'high',
    location: { file, startLine: line },
    remediation: 'Fix it',
    fingerprintDiscriminator: `${ruleId}:${file}:${line}`,
  };
}

describe('M12 Stage 1: Scanner Reliability & Cooperative Cancellation', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('1-3. Scanner receives AbortSignal, timeout triggers abort, and cooperative scanner stops', async () => {
    const root = makeTempProject();
    tempDirs.push(root);

    let receivedSignal: AbortSignal | undefined;
    let abortedObserved = false;
    let loopIterationsAfterAbort = 0;

    const cooperativeSlowScanner: Scanner = {
      id: 'secrets',
      name: 'Cooperative Slow Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(ctx: ScanContext): Promise<ScannerOutput> {
        receivedSignal = ctx.abortSignal;
        await new Promise<void>((resolve) => {
          if (ctx.abortSignal?.aborted) {
            abortedObserved = true;
            resolve();
            return;
          }
          ctx.abortSignal?.addEventListener('abort', () => {
            abortedObserved = true;
            resolve();
          }, { once: true });
        });
        // Cooperative loop check
        for (let i = 0; i < 5; i++) {
          if (ctx.abortSignal?.aborted) break;
          loopIterationsAfterAbort++;
        }
        return { findings: [], partial: true };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(cooperativeSlowScanner);
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['secrets'],
      configOverrides: { scannerTimeoutMs: 30 },
    });

    expect(receivedSignal).toBeDefined();
    expect(abortedObserved).toBe(true);
    expect(loopIterationsAfterAbort).toBe(0);
    expect(report.scanners[0].status).toBe('timedOut');
    expect(report.overallStatus).toBe('failed');
    expect(report.hasFailures).toBe(true);
  });

  test('4. Non-cooperative scanner cannot mutate finalized results or cause unhandled rejection', async () => {
    const root = makeTempProject();
    tempDirs.push(root);

    let lateEmitAttempted = false;
    let resolveLate!: () => void;
    const lateDone = new Promise<void>((r) => {
      resolveLate = r;
    });

    const nonCooperativeScanner: Scanner = {
      id: 'sast',
      name: 'Non-Cooperative Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(ctx: ScanContext): Promise<ScannerOutput> {
        // Ignore abortSignal and emit/resolve after timeout
        setTimeout(() => {
          lateEmitAttempted = true;
          ctx.onPartialFinding?.(makeRawFinding('LATE-001', path.join(root, 'index.ts'), 1));
          resolveLate();
        }, 60);
        await lateDone;
        return {
          findings: [makeRawFinding('LATE-002', path.join(root, 'index.ts'), 1)],
        };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(nonCooperativeScanner);
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['sast'],
      configOverrides: { scannerTimeoutMs: 20 },
    });

    expect(report.scanners[0].status).toBe('timedOut');
    expect(report.findings).toHaveLength(0);

    await lateDone;
    expect(lateEmitAttempted).toBe(true);
    // Finalized report remains untouched
    expect(report.findings).toHaveLength(0);
    expect(report.scanners[0].findingsCount).toBe(0);
  });

  test('5 & 6. Successful scanner findings survive another timeout, and pre-timeout partial findings are preserved', async () => {
    const root = makeTempProject();
    tempDirs.push(root);
    const targetFile = path.join(root, 'index.ts');

    const fastScanner: Scanner = {
      id: 'environment',
      name: 'Fast Environment Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        return {
          findings: [
            {
              ...makeRawFinding('ENV-001', targetFile, 1),
              scanner: 'environment',
            },
          ],
        };
      },
    };

    const partialTimedOutScanner: Scanner = {
      id: 'secrets',
      name: 'Partial Secret Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(ctx: ScanContext): Promise<ScannerOutput> {
        // Emit one finding safely before timeout
        ctx.onPartialFinding?.(makeRawFinding('SEC-001', targetFile, 1));
        await new Promise<void>(() => {
          // Hang until timeout
        });
        return { findings: [] };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(fastScanner);
    registry.register(partialTimedOutScanner);
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['environment', 'secrets'],
      configOverrides: { scannerTimeoutMs: 30, concurrency: 2 },
    });

    expect(report.overallStatus).toBe('partial');
    expect(report.hasFailures).toBe(true);

    const envRes = report.scanners.find((s) => s.scannerId === 'environment')!;
    const secRes = report.scanners.find((s) => s.scannerId === 'secrets')!;
    expect(envRes.status).toBe('success');
    expect(secRes.status).toBe('timedOut');
    expect(secRes.findingsCount).toBe(1);
    expect(secRes.diagnostics.some((d) => d.code === 'SCANNER_TIMEOUT' && d.message.includes('coverage incomplete'))).toBe(true);

    const ruleIds = report.findings.map((f) => f.ruleId).sort();
    expect(ruleIds).toEqual(['ENV-001', 'SEC-001']);
  });

  test('7 & 8. Parent cancellation aborts running/pending scanners and cleans up listeners', async () => {
    const root = makeTempProject();
    tempDirs.push(root);

    const parentController = new AbortController();
    let listenerCount = 0;
    const origAdd = parentController.signal.addEventListener.bind(parentController.signal);
    const origRemove = parentController.signal.removeEventListener.bind(parentController.signal);
    parentController.signal.addEventListener = ((...args: Parameters<AbortSignal['addEventListener']>) => {
      listenerCount++;
      return origAdd(...args);
    }) as AbortSignal['addEventListener'];
    parentController.signal.removeEventListener = ((...args: Parameters<AbortSignal['removeEventListener']>) => {
      listenerCount = Math.max(0, listenerCount - 1);
      return origRemove(...args);
    }) as AbortSignal['removeEventListener'];

    const scanner1: Scanner = {
      id: 'secrets',
      name: 'Scanner 1',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(ctx: ScanContext): Promise<ScannerOutput> {
        parentController.abort('user cancelled');
        await new Promise<void>((resolve) => {
          if (ctx.abortSignal?.aborted) resolve();
          else ctx.abortSignal?.addEventListener('abort', () => resolve(), { once: true });
        });
        return { findings: [] };
      },
    };

    const scanner2: Scanner = {
      id: 'sast',
      name: 'Scanner 2',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        return { findings: [makeRawFinding('SAST-001', path.join(root, 'index.ts'), 1)] };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(scanner1);
    registry.register(scanner2);
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['secrets', 'sast'],
      abortSignal: parentController.signal,
      configOverrides: { concurrency: 1, scannerTimeoutMs: 5000 },
    });

    expect(report.scanners[0].status).toBe('cancelled');
    expect(report.scanners[1].status).toBe('cancelled');
    expect(report.overallStatus).toBe('failed');
    expect(listenerCount).toBe(0);
  });

  test('9. OsvProvider forwards AbortSignal, stops on abort without retrying, and preserves offline mode', async () => {
    let fetchCalls = 0;
    let receivedSignal: AbortSignal | undefined;
    const parentController = new AbortController();

    const provider = new OsvProvider({
      retryBaseDelayMs: 5,
      fetchFn: async (_url, init) => {
        fetchCalls++;
        receivedSignal = init?.signal;
        parentController.abort();
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        throw err;
      },
    });

    const res = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }],
      { abortSignal: parentController.signal, timeoutMs: 2000 }
    );

    expect(fetchCalls).toBe(1); // Must not retry on parent abort
    expect(receivedSignal?.aborted).toBe(true);
    expect(res.status).toBe('failed');
    expect(res.error).toContain('cancelled');

    // Pre-aborted signal makes 0 network calls
    const preAborted = new AbortController();
    preAborted.abort();
    const resPre = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'express', version: '4.18.0' }],
      { abortSignal: preAborted.signal }
    );
    expect(fetchCalls).toBe(1);
    expect(resPre.status).toBe('failed');

    // Offline mode still returns offline
    const resOffline = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'express', version: '4.18.0' }],
      { offline: true }
    );
    expect(resOffline.status).toBe('offline');
  });

  test('10. JSON, SARIF, and Terminal reporters accurately represent timedOut and cancelled statuses', async () => {
    const root = makeTempProject();
    tempDirs.push(root);
    const targetFile = path.join(root, 'index.ts');

    const okScanner: Scanner = {
      id: 'environment',
      name: 'Env Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        return {
          findings: [{ ...makeRawFinding('ENV-001', targetFile, 1), scanner: 'environment' }],
        };
      },
    };
    const timeoutScanner: Scanner = {
      id: 'secrets',
      name: 'Secret Scanner',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        await new Promise(() => {});
        return { findings: [] };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(okScanner);
    registry.register(timeoutScanner);
    const report = await new ScanEngine(registry).run({
      root,
      scanners: ['environment', 'secrets'],
      configOverrides: { scannerTimeoutMs: 20, concurrency: 2 },
    });

    const reporting = new ReportingEngine();
    const jsonStr = reporting.generateFromScanReport(report, { format: 'json' });
    const jsonObj = JSON.parse(jsonStr);
    expect(jsonObj.scan.status).toBe('partial');
    expect(jsonObj.scan.hasFailures).toBe(true);
    const jsonSec = jsonObj.scan.scanners.find((s: { scannerId: string }) => s.scannerId === 'secrets');
    expect(jsonSec.status).toBe('timedOut');

    const sarifStr = reporting.generateFromScanReport(report, { format: 'sarif' });
    const sarifObj = JSON.parse(sarifStr);
    expect(sarifObj.runs[0].invocations[0].executionSuccessful).toBe(false);

    const termStr = reporting.generateFromScanReport(report, { format: 'terminal', noColor: true });
    expect(termStr).toContain('Status:    PARTIAL');
    expect(termStr).toContain('Coverage:  INCOMPLETE');
    expect(termStr).toContain('TIMED_OUT');
  });

  test('11. CLI exit codes reflect incomplete execution under --fail-on-incomplete', () => {
    const root = makeTempProject();
    tempDirs.push(root);
    fs.writeFileSync(path.join(root, 'extra.ts'), 'export const b = 2;\n', 'utf8');
    fs.writeFileSync(
      path.join(root, '.securetrailrc.json'),
      JSON.stringify({ maxFiles: 1 }),
      'utf8'
    );

    const cliPath = path.resolve(__dirname, '../../dist/cli.js');
    const res = spawnSync(
      process.execPath,
      [cliPath, 'scan', root, '--secrets', '--offline', '--fail-on-incomplete', '--format', 'json'],
      { encoding: 'utf8' }
    );

    expect(res.status).toBe(1);
    const parsed = JSON.parse(res.stdout);
    expect(parsed.scan.status).toBe('partial');
  });
});
