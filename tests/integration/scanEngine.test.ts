// tests/integration/scanEngine.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  LegacyEnvironmentScanner,
  ScanEngine,
  Scanner,
  ScannerRegistry,
} from '../../src/core';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-engine-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('ScanEngine Integration', () => {
  test('runs LegacyEnvironmentScanner and redacts all secrets in findings', async () => {
    const secretVal = 'sk-proj-abcdefghijklmnopqrstuvwxyz123456';
    const root = createProject({
      '.gitignore': '.env*\nnode_modules/\n',
      '.env': `OPENAI_API_KEY=${secretVal}\nDEAD_VAR=unused_secret_value`,
      'src/app.ts': 'const k = process.env.OPENAI_API_KEY; const m = process.env.MISSING_KEY;',
    });

    const registry = new ScannerRegistry();
    registry.register(new LegacyEnvironmentScanner());

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['environment'],
    });

    expect(report.overallStatus).toBe('success');
    expect(report.hasFailures).toBe(false);
    expect(report.scanners).toHaveLength(1);
    expect(report.scanners[0].status).toBe('success');
    expect(report.findings.length).toBeGreaterThanOrEqual(2);

    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(secretVal);
    expect(serialized).not.toContain('unused_secret_value');
  });

  test('records partial failure and sanitizes secret-bearing scanner errors', async () => {
    const root = createProject({
      '.gitignore': '.env*\n',
      '.env': 'API_KEY=ok',
      'src/app.ts': 'const k = process.env.API_KEY;',
    });

    const failingScanner: Scanner = {
      id: 'secrets',
      name: 'Failing Secrets Scanner',
      version: '1.0.0',
      supportedExtensions: ['.ts'],
      async scan() {
        throw new Error('Crash processing token ghp_1234567890abcdefghijklmnopqrstuvwxyz');
      },
    };

    const registry = new ScannerRegistry();
    registry.register(new LegacyEnvironmentScanner());
    registry.register(failingScanner);

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['environment', 'secrets'],
    });

    expect(report.overallStatus).toBe('partial');
    expect(report.hasFailures).toBe(true);

    const failed = report.scanners.find((s) => s.scannerId === 'secrets');
    expect(failed?.status).toBe('failed');
    expect(failed?.error).not.toContain('ghp_1234567890');
    expect(failed?.error).toContain('[REDACTED]');
  });

  test('records timeout as failed scanner and marks skipped unregistered scanners', async () => {
    const root = createProject({ 'src/a.ts': 'export const a = 1;' });

    const slowScanner: Scanner = {
      id: 'sast',
      name: 'Slow SAST',
      version: '1.0.0',
      supportedExtensions: ['.ts'],
      async scan() {
        await new Promise((resolve) => setTimeout(resolve, 200));
        return { findings: [] };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(slowScanner);

    const engine = new ScanEngine(registry);
    const report = await engine.run({
      root,
      scanners: ['sast', 'dependencies'],
      configOverrides: { scannerTimeoutMs: 25 },
    });

    expect(report.overallStatus).toBe('failed');
    expect(report.hasFailures).toBe(true);
    expect(report.scanners.find((s) => s.scannerId === 'sast')?.status).toBe('timedOut');
    expect(report.scanners.find((s) => s.scannerId === 'dependencies')?.status).toBe('skipped');
  });
});
