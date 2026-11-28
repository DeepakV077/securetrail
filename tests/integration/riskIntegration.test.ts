// tests/integration/riskIntegration.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { RiskEngine } from '../../src/risk';
import { DependencyScanner } from '../../src/scanners/dependencies';
import { EnvironmentScanner } from '../../src/scanners/environment';
import { SastScanner } from '../../src/scanners/sast';
import { SecretScanner } from '../../src/scanners/secrets';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m6-int-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('M6 ScanEngine Integration & Performance Benchmarks', () => {
  test('riskAssessment is opt-in by default and runs M2-M5 -> M6 when enabled', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const root = createProject({
      '.gitignore': 'node_modules/\n',
      '.env': `GITHUB_TOKEN=${synthGh}\n`,
      '.env.example': 'GITHUB_TOKEN=\n',
      'src/auth/handler.ts': `
        const tok = process.env.GITHUB_TOKEN;
        export function login(req: any, db: any) {
          return db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
        }
      `,
    });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    registry.register(new EnvironmentScanner());
    registry.register(new DependencyScanner());
    registry.register(new SastScanner());
    const engine = new ScanEngine(registry);

    // Default: opt-in -> riskAssessment undefined
    const defaultReport = await engine.run({ root, offline: true });
    expect(defaultReport.riskAssessment).toBeUndefined();

    // Enabled via risk: true with all 4 scanners
    const riskReport = await engine.run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
      risk: true,
    });

    expect(riskReport.riskAssessment).toBeDefined();
    expect(riskReport.riskAssessment!.status).toBe('success');
    expect(riskReport.riskAssessment!.posture.overallRiskScore).toBeGreaterThan(70);
    expect(riskReport.riskAssessment!.correlations.length).toBeGreaterThanOrEqual(1);
    expect(riskReport.riskAssessment!.remediationPlans.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(riskReport)).not.toContain(synthGh);
  });

  test('performance benchmark: 100, 1000, 5000, and 10000 findings', () => {
    const riskEngine = new RiskEngine();
    const buildBatch = (count: number) =>
      Array.from({ length: count }, (_, i) =>
        normalizeFinding(
          {
            ruleId: i % 2 === 0 ? 'SAST-001' : 'DEP-003',
            scanner: i % 2 === 0 ? 'sast' : 'dependencies',
            title: `Finding ${i}`,
            description: `Description ${i}`,
            severity: i % 5 === 0 ? 'critical' : 'medium',
            confidence: 'high',
            location: { file: `/repo/src/mod${i % 50}.ts`, startLine: (i % 100) + 1 },
            remediation: 'Fix',
            fingerprintDiscriminator: `bench-${i}`,
          },
          '/repo'
        )
      );

    for (const size of [100, 1000, 5000, 10000]) {
      const batch = buildBatch(size);
      const t0 = Date.now();
      const res = riskEngine.assess(batch);
      const elapsed = Date.now() - t0;

      if (size <= 1000) {
        expect(res.status).toBe('success');
        expect(res.assessedFindings).toHaveLength(size);
      } else if (size <= 5000) {
        // Assessed all 5000 findings, but correlation/graph pools cap at 1000 -> partial
        expect(res.status).toBe('partial');
        expect(res.assessedFindings).toHaveLength(size);
      } else {
        expect(res.status).toBe('partial');
        expect(res.assessedFindings).toHaveLength(5000);
        expect(res.unassessedFingerprints).toHaveLength(5000);
      }
      expect(elapsed).toBeLessThan(10_000);
    }
  });
});
