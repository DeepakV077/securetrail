// tests/integration/m121HardeningAndPerf.test.ts
// M12.1: Security Hardening, Cooperative Timeouts, Config/Scanner Validation,
// Coverage/Duration Accuracy, OSV Body Limits & Secret FP/TP Regression

import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry, ScanEngine, ScannerRegistry } from '../../src/core';
import { Scanner, ScannerOutput } from '../../src/core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { ReportingEngine } from '../../src/reporting';
import { OsvProvider } from '../../src/scanners/dependencies/providers/osvProvider';
import { scanGitHistory } from '../../src/scanners/secrets/detectors/gitHistoryScanner';
import { SecretScanner } from '../../src/scanners/secrets';
import { inspectGitContext } from '../../src/utils/git/gitContext';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(files: Record<string, string> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m121-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('M12.1 Security, Reliability, Performance & Accuracy', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
    }
    tempDirs.length = 0;
  });

  test('1. P0 Security: malicious core.fsmonitor in .git/config never executes during gitContext or gitHistory', async () => {
    const dir = makeTempDir({
      '.gitignore': 'ignored.env\n',
      'tracked.ts': 'export const ok = 1;\n',
      'ignored.env': 'FOO=bar\n',
      'file with spaces.ts': 'export const s = 2;\n',
    });
    tempDirs.push(dir);

    execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['add', '.gitignore', 'tracked.ts', 'file with spaces.ts'], { cwd: dir, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: dir, stdio: 'ignore' });

    const markerPath = path.join(dir, 'fsmonitor_pwned.txt').replace(/\\/g, '/');
    const maliciousCmd = `${process.execPath.replace(/\\/g, '/')} -e "require('fs').writeFileSync('${markerPath}','pwned')"`;
    execFileSync('git', ['config', 'core.fsmonitor', maliciousCmd], { cwd: dir, stdio: 'ignore' });

    const gitCtx = await inspectGitContext(dir, ['tracked.ts', 'ignored.env', 'file with spaces.ts']);
    expect(gitCtx.isGitRepo).toBe(true);
    expect(gitCtx.getStatus('tracked.ts')).toBe('tracked');
    expect(gitCtx.getStatus('ignored.env')).toBe('ignored');
    expect(gitCtx.getStatus('file with spaces.ts')).toBe('tracked');
    expect(fs.existsSync(markerPath)).toBe(false);

    const hist = await scanGitHistory(dir, { maxCommits: 5 });
    expect(hist.partial).toBe(false);
    expect(fs.existsSync(markerPath)).toBe(false);
  }, 15_000);

  test('2. P0 Reliability: deterministic cooperative timeout works across secrets, environment, and sast', async () => {
    const dir = makeTempDir({ 'src/a.ts': 'export const ok = 1;\n' });
    tempDirs.push(dir);

    for (const sc of ['secrets', 'environment', 'sast'] as const) {
      let abortedObserved = false;
      const controlledScanner: Scanner = {
        id: sc,
        name: `Controlled ${sc}`,
        version: SECURETRAIL_VERSION,
        supportedExtensions: [],
        async scan(ctx): Promise<ScannerOutput> {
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
          return { findings: [], partial: true };
        },
      };

      const reg = new ScannerRegistry();
      reg.register(controlledScanner);
      const t0 = Date.now();
      const rep = await new ScanEngine(reg).run({
        root: dir,
        scanners: [sc],
        configOverrides: { scannerTimeoutMs: 40 },
      });
      const elapsed = Date.now() - t0;
      expect(elapsed).toBeLessThan(2000);
      expect(abortedObserved).toBe(true);
      expect(rep.scanners[0].status).toBe('timedOut');
    }
  }, 15_000);

  test('3 & 4. P0 Reliability: malformed config and invalid --scanner exit with code 2', () => {
    const badCfgDir = makeTempDir({
      '.securetrailrc.json': JSON.stringify({
        scanners: 'secrets',
        concurrency: 'fast',
        maxFiles: -4,
        maxFileSizeBytes: -10,
        scannerTimeoutMs: -1,
        excludeDirs: 'node_modules',
      }),
      'index.ts': 'export const x = 1;\n',
    });
    tempDirs.push(badCfgDir);

    const valRes = spawnSync(process.execPath, [CLI_PATH, 'config', 'validate', badCfgDir], { encoding: 'utf8' });
    expect(valRes.status).toBe(2);

    const scanBadCfg = spawnSync(process.execPath, [CLI_PATH, 'scan', badCfgDir, '--offline', '--format', 'json'], {
      encoding: 'utf8',
    });
    expect(scanBadCfg.status).toBe(2);

    const cleanDir = makeTempDir({ 'index.ts': 'export const x = 1;\n' });
    tempDirs.push(cleanDir);

    const badScanner = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', cleanDir, '--scanner', 'secretz', '--offline', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(badScanner.status).toBe(2);
    expect(badScanner.stderr).toContain('INVALID_OPTION');

    const dupScanner = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', cleanDir, '--scanner', 'secrets,secrets', '--offline'],
      { encoding: 'utf8' }
    );
    expect(dupScanner.status).toBe(2);
  });

  test('5. P0 Trust: FILE_TOO_LARGE marks scan partial, coverage incomplete, and fails --fail-on-incomplete', async () => {
    const dir = makeTempDir({
      '.securetrailrc.json': JSON.stringify({ maxFileSizeBytes: 50 }),
      'small.ts': 'export const a = 1;\n',
      'large.ts': 'export const big = "' + 'x'.repeat(200) + '";\n',
    });
    tempDirs.push(dir);

    const rep = await new ScanEngine(createDefaultScannerRegistry()).run({
      root: dir,
      scanners: ['secrets'],
      risk: true,
    });

    expect(rep.overallStatus).toBe('partial');
    expect(rep.coverage?.oversizedFilesSkipped).toBe(1);
    expect(rep.coverage?.isComplete).toBe(false);
    expect(rep.riskAssessment?.posture.isComplete).toBe(false);

    const cliRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--secrets', '--offline', '--fail-on-incomplete', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(cliRes.status).toBe(1);
  });

  test('6. P0 Trust: --ignore-project-config ignores repository-local exclusions', () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const dir = makeTempDir({
      '.securetrailrc.json': JSON.stringify({ excludeDirs: ['hidden_secrets'] }),
      'hidden_secrets/leak.ts': `export const tok = "${synthGh}";\n`,
    });
    tempDirs.push(dir);

    const withProjCfg = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--secrets', '--offline', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(withProjCfg.status).toBe(0);

    const ignoreProjCfg = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--secrets', '--offline', '--ignore-project-config', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(ignoreProjCfg.status).toBe(1);
    const parsed = JSON.parse(ignoreProjCfg.stdout);
    expect(parsed.findings.length).toBeGreaterThanOrEqual(1);
    expect(ignoreProjCfg.stdout).not.toContain(synthGh);
  });

  test('10. P1 Performance: totalDurationMs measures wall-clock elapsed time, not sum of concurrent scanners', async () => {
    const dir = makeTempDir({ 'a.ts': 'export const a = 1;\n' });
    tempDirs.push(dir);

    const makeSlow = (id: 'secrets' | 'sast'): Scanner => ({
      id,
      name: id,
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        await new Promise((r) => setTimeout(r, 80));
        return { findings: [] };
      },
    });
    const reg = new ScannerRegistry();
    reg.register(makeSlow('secrets'));
    reg.register(makeSlow('sast'));

    const rep = await new ScanEngine(reg).run({
      root: dir,
      scanners: ['secrets', 'sast'],
      configOverrides: { concurrency: 2 },
    });
    const norm = new ReportingEngine().generateFromScanReport(rep, { format: 'json' });
    const parsed = JSON.parse(norm);
    expect(parsed.scan.aggregateScannerMs).toBeGreaterThanOrEqual(140);
    expect(parsed.scan.durationMs).toBeLessThan(parsed.scan.aggregateScannerMs);
  });

  test('11. P1 Network: OSV enforces timeout during body read and maxResponseBytes while streaming', async () => {
    // Stalled body read -> times out
    const stalledProvider = new OsvProvider({
      retryBaseDelayMs: 1,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => new Promise<string>(() => {}),
      }),
    });
    const t0 = Date.now();
    const stalledRes = await stalledProvider.lookupBatch(
      [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }],
      { timeoutMs: 200 }
    );
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(stalledRes.status).toBe('failed');

    // Streaming body exceeding maxResponseBytes -> fails without caching
    const bigProvider = new OsvProvider({
      retryBaseDelayMs: 1,
      maxResponseBytes: 1024,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => '',
        body: {
          getReader: () => {
            let sent = false;
            return {
              read: async () => {
                if (sent) return { done: true };
                sent = true;
                return { done: false, value: new Uint8Array(2048) };
              },
              cancel: async () => {},
            };
          },
        },
      }),
    });
    const bigRes = await bigProvider.lookupBatch([{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }]);
    expect(bigRes.status).toBe('failed');
    expect(bigRes.error).toContain('exceeded maximum allowed size');
  });

  test('12. P1 Accuracy: reduces auth-error/placeholder FPs while preserving genuine secrets', async () => {
    const synthSecret = 'sk_live_' + '9f8e7d6c5b4a3210fedcba9876543210';
    const synthDbUrl = 'postgres://appuser:SynthSecretPass123!@db.example.internal/app';
    const dir = makeTempDir({
      'src/authErrors.ts': `
        export const WEAK_PASSWORD = "auth/weak-password";
        export const INVALID_API_KEY = "auth/invalid-api-key";
        export const passwordLabel = "Enter your password";
        export const placeholderToken = "YOUR_API_TOKEN_HERE";
        export const errorCode = "INVALID_API_KEY";
      `,
      'src/realSecrets.ts': `
        export const API_KEY = "${synthSecret}";
        export const DATABASE_URL = "${synthDbUrl}";
      `,
    });
    tempDirs.push(dir);

    const rep = await new ScanEngine(createDefaultScannerRegistry()).run({
      root: dir,
      scanners: ['secrets'],
    });

    const fpFindings = rep.findings.filter((f) => f.location.file.includes('authErrors.ts'));
    const tpFindings = rep.findings.filter((f) => f.location.file.includes('realSecrets.ts'));

    expect(fpFindings.filter((f) => f.severity === 'critical' || f.severity === 'high')).toHaveLength(0);
    expect(tpFindings.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(rep)).not.toContain(synthSecret);
    expect(JSON.stringify(rep)).not.toContain('SynthSecretPass123!');
  });
});
