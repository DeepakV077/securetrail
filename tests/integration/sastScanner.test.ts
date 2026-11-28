// tests/integration/sastScanner.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DEFAULT_SCAN_CONFIG, ScanEngine, ScannerRegistry } from '../../src/core';
import { DependencyScanner } from '../../src/scanners/dependencies';
import { EnvironmentScanner } from '../../src/scanners/environment';
import { SastScanner } from '../../src/scanners/sast';
import { SecretScanner } from '../../src/scanners/secrets';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-sast-int-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('SastScanner & Multi-Scanner Integration', () => {
  test('SAST is opt-in in DEFAULT_SCAN_CONFIG.scanners', () => {
    expect(DEFAULT_SCAN_CONFIG.scanners).not.toContain('sast');
    expect(DEFAULT_SCAN_CONFIG.scanners).toEqual(['environment', 'secrets', 'dependencies']);
  });

  test('executes SastScanner through ScanEngine and reports parse errors as partial', async () => {
    const root = createProject({
      'src/vuln.ts': `
        export function handler(req: any, db: any) {
          const id = req.query.id;
          return db.query(\`SELECT * FROM items WHERE id = \${id}\`);
        }
      `,
      'src/broken.ts': 'const x = ; function ( {',
    });

    const registry = new ScannerRegistry();
    registry.register(new SastScanner());
    const engine = new ScanEngine(registry);

    const report = await engine.run({ root, scanners: ['sast'] });
    expect(report.overallStatus).toBe('partial');
    expect(report.findings.some((f) => f.ruleId === 'SAST-001')).toBe(true);
    expect(
      report.scanners[0].diagnostics.some((d) => d.code === 'SAST_PARSE_ERROR')
    ).toBe(true);
  });

  test('runs all four scanners together (secrets, environment, dependencies, sast)', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const root = createProject({
      '.gitignore': 'node_modules/\n',
      '.env': `GITHUB_TOKEN=${synthGh}\n`,
      '.env.example': 'GITHUB_TOKEN=\n',
      'package.json': JSON.stringify({ name: 'all4', dependencies: { ms: '^2.1.0' } }),
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'all4' },
          'node_modules/ms': { version: '2.1.3', integrity: 'sha512-ms' },
        },
      }),
      'src/app.ts': `
        const tok = process.env.GITHUB_TOKEN;
        export function run(req: any, cp: any) {
          cp.exec(req.query.cmd);
        }
      `,
    });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    registry.register(new EnvironmentScanner());
    registry.register(new DependencyScanner());
    registry.register(new SastScanner());

    const report = await new ScanEngine(registry).run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
    });

    expect(report.scanners).toHaveLength(4);
    expect(report.findings.some((f) => f.scanner === 'secrets')).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'environment')).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'sast' && f.ruleId === 'SAST-003')).toBe(true);
    expect(JSON.stringify(report)).not.toContain(synthGh);
  });
});
