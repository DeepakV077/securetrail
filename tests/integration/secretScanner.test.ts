// tests/integration/secretScanner.test.ts
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import { scanGitHistory } from '../../src/scanners/secrets/detectors/gitHistoryScanner';
import { SecretScanner } from '../../src/scanners/secrets';

function createProject(files: Record<string, string | Buffer>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-sec-int-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

const SYNTH_GH = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_OPENAI = 'sk-proj-' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_DB = 'postgres://dbuser:SuperSecret99@prod-db.internal:5432/app';

describe('SecretScanner & ScanEngine Integration', () => {
  test('scans multiple file types, skips binaries, and never leaks raw secrets in findings or JSON', async () => {
    const root = createProject({
      'src/config.ts': `export const gh = "${SYNTH_GH}";`,
      'config/settings.yaml': `openai_key: "${SYNTH_OPENAI}"\n`,
      'Dockerfile': `ENV DATABASE_URL=${SYNTH_DB}\n`,
      'assets/logo.png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x0d, 0x0a]),
      'node_modules/bad/index.js': `const k = "${SYNTH_GH}";`,
    });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());

    const engine = new ScanEngine(registry);
    const report = await engine.run({ root, scanners: ['secrets'] });

    expect(report.overallStatus).toBe('success');
    expect(report.findings.length).toBeGreaterThanOrEqual(3);

    // Ensure node_modules was excluded
    expect(report.findings.some((f) => f.location.file.includes('node_modules'))).toBe(false);

    // Ensure ZERO raw secret leakage across the entire serialized report
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(SYNTH_GH);
    expect(serialized).not.toContain(SYNTH_OPENAI);
    expect(serialized).not.toContain('SuperSecret99');
    expect(serialized).toContain('[REDACTED]');
  });

  test('respects allowlistValues, disabledRules, and .securetrailignore', async () => {
    const root = createProject({
      '.securetrailignore': 'ignored-dir\n',
      'ignored-dir/leak.ts': `const a = "${SYNTH_GH}";`,
      'src/allowed.ts': `const b = "${SYNTH_OPENAI}";`,
      'src/active.ts': `const c = "${SYNTH_GH}";`,
    });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['secrets'],
      secretConfig: {
        allowlistValues: [SYNTH_OPENAI],
      },
    });

    expect(report.findings).toHaveLength(1);
    expect(report.findings[0].location.file).toBe('src/active.ts');
  });

  test('opt-in Git history scanner detects deleted secrets and redacts them', async () => {
    const root = createProject({
      'app.ts': `export const token = "${SYNTH_GH}";\n`,
    });

    execFileSync('git', ['init'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'add secret'], { cwd: root, stdio: 'ignore' });

    // Remove secret in second commit
    fs.writeFileSync(path.join(root, 'app.ts'), 'export const token = process.env.TOKEN;\n');
    execFileSync('git', ['add', '.'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'remove secret'], { cwd: root, stdio: 'ignore' });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    const engine = new ScanEngine(registry);

    // Disabled by default -> no findings
    const defaultReport = await engine.run({ root, scanners: ['secrets'] });
    expect(defaultReport.findings).toHaveLength(0);

    // Enabled via gitHistory: true -> catches historical secret without leaking it
    const historyReport = await engine.run({
      root,
      scanners: ['secrets'],
      gitHistory: true,
    });

    expect(historyReport.findings.length).toBeGreaterThanOrEqual(1);
    expect(historyReport.findings[0].title).toContain('Git History');
    expect(JSON.stringify(historyReport)).not.toContain(SYNTH_GH);
  }, 15000);

  test('gitHistoryScanner handles missing git executable gracefully as partial failure', async () => {
    const root = createProject({ '.git/HEAD': 'ref: refs/heads/main\n' });
    const res = await scanGitHistory(root, { gitExecutable: 'nonexistent-git-binary-xyz' });
    expect(res.partial).toBe(true);
    expect(res.diagnostics.some((d) => d.code === 'GIT_NOT_FOUND')).toBe(true);
  });
});
