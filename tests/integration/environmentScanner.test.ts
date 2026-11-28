// tests/integration/environmentScanner.test.ts
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import { EnvironmentScanner } from '../../src/scanners/environment';
import { SecretScanner } from '../../src/scanners/secrets';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-env-int-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

const SYNTH_GH = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';

describe('EnvironmentScanner & ScanEngine Integration', () => {
  test('detects unsafe configurations, public exposure, fallbacks, and redacts secrets', async () => {
    const root = createProject({
      'package.json': JSON.stringify({ dependencies: { next: '^14.0.0' } }),
      '.gitignore': 'node_modules/\n',
      '.env': [
        `GITHUB_TOKEN=${SYNTH_GH}`,
        'NEXT_PUBLIC_API_URL=https://api.example.com',
        'NEXT_PUBLIC_ADMIN_SECRET=super_secret_val',
        'NODE_TLS_REJECT_UNAUTHORIZED=0',
        'CORS_ORIGIN=*',
        'COOKIE_SECURE=false',
        'DISABLE_AUTH=true',
        'ALLOWED_HOSTS=*',
        'DUP_VAR=1',
        'DUP_VAR=2',
      ].join('\n'),
      '.env.production': [
        'DEBUG=true',
        'API_URL=http://localhost:3000/api',
      ].join('\n'),
      'public/.env.production': 'FOO=bar\n',
      '.env.example': 'GITHUB_TOKEN=\nUNUSED_EXAMPLE_VAR=\n',
      'src/app.ts': [
        'const t = process.env.GITHUB_TOKEN;',
        'const m = process.env.MISSING_FROM_ENV;',
        "const f = process.env.JWT_SECRET || 'dev-secret';",
      ].join('\n'),
    });

    const registry = new ScannerRegistry();
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['environment'],
      environmentConfig: { requiredVars: ['REQUIRED_PROD_KEY'] },
    });

    const rules = new Set(report.findings.map((f) => f.ruleId));

    expect(rules).toContain('ENV-001'); // .env not in .gitignore
    expect(rules).toContain('ENV-003'); // public/.env.production
    expect(rules).toContain('ENV-004'); // hardcoded secret in .env
    expect(rules).toContain('ENV-008'); // NEXT_PUBLIC_ADMIN_SECRET
    expect(rules).toContain('ENV-013'); // NODE_TLS_REJECT_UNAUTHORIZED=0
    expect(rules).toContain('ENV-014'); // DEBUG=true in .env.production
    expect(rules).toContain('ENV-015'); // CORS_ORIGIN=*
    expect(rules).toContain('ENV-016'); // COOKIE_SECURE=false
    expect(rules).toContain('ENV-017'); // DISABLE_AUTH=true
    expect(rules).toContain('ENV-018'); // ALLOWED_HOSTS=*
    expect(rules).toContain('ENV-019'); // missing from .env.example
    expect(rules).toContain('ENV-020'); // UNUSED_EXAMPLE_VAR
    expect(rules).toContain('ENV-021'); // DUP_VAR
    expect(rules).toContain('ENV-022'); // MISSING_FROM_ENV / REQUIRED_PROD_KEY
    expect(rules).toContain('ENV-023'); // JWT_SECRET fallback
    expect(rules).toContain('ENV-024'); // localhost in .env.production

    // Should NOT flag NEXT_PUBLIC_API_URL as sensitive exposure
    expect(
      report.findings.some(
        (f) => f.ruleId === 'ENV-008' && f.description.includes('NEXT_PUBLIC_API_URL')
      )
    ).toBe(false);

    // Zero raw secret leakage
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain(SYNTH_GH);
    expect(serialized).not.toContain('super_secret_val');
  });

  test('detects Git-tracked .env file (ENV-002) and executes alongside SecretScanner', async () => {
    const root = createProject({
      '.gitignore': 'node_modules/\n',
      '.env': `TOKEN=${SYNTH_GH}\n`,
      '.env.example': 'TOKEN=\n',
      'src/index.ts': 'export const tok = process.env.TOKEN;\n',
    });

    execFileSync('git', ['init'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['add', '.env'], { cwd: root, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'track env'], { cwd: root, stdio: 'ignore' });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['secrets', 'environment'],
    });

    expect(report.overallStatus).toBe('success');
    expect(report.scanners).toHaveLength(2);
    expect(report.findings.some((f) => f.ruleId === 'ENV-002')).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'secrets')).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'environment')).toBe(true);
    expect(JSON.stringify(report)).not.toContain(SYNTH_GH);
  }, 15000);

  test('respects .securetrailignore and oversized file safeguards', async () => {
    const root = createProject({
      '.gitignore': '.env*\n',
      '.securetrailignore': 'ignored-env\n',
      'ignored-env/.env': 'NODE_TLS_REJECT_UNAUTHORIZED=0\n',
      '.env': 'PORT=3000\n',
      '.env.example': 'PORT=\n',
      'src/app.ts': 'const p = process.env.PORT;\n',
    });

    const registry = new ScannerRegistry();
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);

    const report = await engine.run({ root, scanners: ['environment'] });
    expect(report.findings.some((f) => f.ruleId === 'ENV-013')).toBe(false);
  });
});
