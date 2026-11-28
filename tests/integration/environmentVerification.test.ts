// tests/integration/environmentVerification.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import { scanFile } from '../../src/scanner/sourceScanner';
import { EnvironmentScanner } from '../../src/scanners/environment';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m3-ver-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('Milestone 3 Security Verification', () => {
  test('does not over-redact common non-secret env values like "production" in descriptions', async () => {
    const root = createProject({
      '.gitignore': '.env*\n',
      '.env': 'NODE_ENV=production\nSECRET_KEY=my_actual_secret_val_99\n',
      '.env.production': 'DEBUG=true\n',
      '.env.example': 'NODE_ENV=\nSECRET_KEY=\n',
      'src/app.ts': 'const env = process.env.NODE_ENV; const s = process.env.SECRET_KEY;',
    });

    const registry = new ScannerRegistry();
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);
    const report = await engine.run({ root, scanners: ['environment'] });

    const debugFinding = report.findings.find((f) => f.ruleId === 'ENV-014');
    expect(debugFinding).toBeDefined();
    expect(debugFinding?.description).toContain('production');
    expect(JSON.stringify(report)).not.toContain('my_actual_secret_val_99');
  });

  test('verifies ENV-006 (missing .env.example), ENV-007 (Vite), ENV-009 (React), ENV-010 (Nuxt), ENV-011 (Astro), ENV-012 (SvelteKit), ENV-025 (Next.js AST)', async () => {
    const frameworks: Array<{
      deps: Record<string, string>;
      env: string;
      expectedRule: string;
    }> = [
      { deps: { vite: '^5.0.0' }, env: 'VITE_PRIVATE_KEY=abc123\n', expectedRule: 'ENV-007' },
      { deps: { react: '^18.0.0' }, env: 'REACT_APP_DB_PASSWORD=abc123\n', expectedRule: 'ENV-009' },
      { deps: { nuxt: '^3.0.0' }, env: 'NUXT_PUBLIC_API_SECRET=abc123\n', expectedRule: 'ENV-010' },
      { deps: { astro: '^4.0.0' }, env: 'PUBLIC_TOKEN=abc123\n', expectedRule: 'ENV-011' },
      { deps: { '@sveltejs/kit': '^2.0.0' }, env: 'PUBLIC_SECRET_KEY=abc123\n', expectedRule: 'ENV-012' },
    ];

    const registry = new ScannerRegistry();
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);

    for (const fw of frameworks) {
      const root = createProject({
        '.gitignore': '.env*\n',
        'package.json': JSON.stringify({ dependencies: fw.deps }),
        '.env': fw.env,
        'src/index.ts': 'export const x = 1;',
      });
      const report = await engine.run({ root, scanners: ['environment'] });
      const rules = new Set(report.findings.map((f) => f.ruleId));
      expect(rules).toContain(fw.expectedRule);
      expect(rules).toContain('ENV-006'); // no .env.example
    }

    // ENV-025: import.meta.env used in Next.js
    const nextRoot = createProject({
      '.gitignore': '.env*\n',
      'package.json': JSON.stringify({ dependencies: { next: '^14.0.0' } }),
      '.env': 'API_URL=https://example.com\n',
      '.env.example': 'API_URL=\n',
      'src/app.ts': 'const u = import.meta.env.API_URL;',
    });
    const nextReport = await engine.run({ root: nextRoot, scanners: ['environment'] });
    expect(nextReport.findings.some((f) => f.ruleId === 'ENV-025')).toBe(true);
  });

  test('AST analysis resolves constant folding and ignores string-literal false positives', () => {
    const root = createProject({
      'src/ast.ts': `
        const k = 'FOLDED_KEY';
        const a = process.env[k];
        const b = process.env.DIRECT_KEY;
        const c = import.meta.env.VITE_KEY;
        const { DESTRUCTURED_KEY } = process.env;
        const fakeInString = "process.env.NOT_AN_ENV_USAGE";
        // process.env.COMMENTED_OUT_KEY
      `,
    });

    const usages = scanFile(path.join(root, 'src/ast.ts'));
    const keys = usages.map((u) => u.key);
    expect(keys).toContain('FOLDED_KEY');
    expect(keys).toContain('DIRECT_KEY');
    expect(keys).toContain('VITE_KEY');
    expect(keys).toContain('DESTRUCTURED_KEY');
    expect(keys).not.toContain('NOT_AN_ENV_USAGE');
    expect(keys).not.toContain('COMMENTED_OUT_KEY');
  });

  test('handles non-git repository without crashing on ENV-002', async () => {
    const root = createProject({
      '.gitignore': '.env*\n',
      '.env': 'PORT=3000\n',
      '.env.example': 'PORT=\n',
      'src/app.ts': 'const p = process.env.PORT;',
    });

    const registry = new ScannerRegistry();
    registry.register(new EnvironmentScanner());
    const engine = new ScanEngine(registry);
    const report = await engine.run({ root, scanners: ['environment'] });
    expect(report.overallStatus).toBe('success');
    expect(report.findings.some((f) => f.ruleId === 'ENV-002')).toBe(false);
  });
});
