// tests/integration/m12Stage6UniversalRegression.test.ts
// M12 Stage 6: Universal End-to-End Regression Suite & Security/Reporting Invariants

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  createDefaultScannerRegistry,
  ScanEngine,
  ScannerRegistry,
} from '../../src/core';
import { Scanner, ScannerOutput } from '../../src/core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { ReportingEngine } from '../../src/reporting';
import { validateJsonReportStructure } from '../../src/reporting/reporters/json/jsonReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { DependencyScanner } from '../../src/scanners/dependencies';
import { EnvironmentScanner } from '../../src/scanners/environment';
import { SastScanner } from '../../src/scanners/sast';
import { SecretScanner } from '../../src/scanners/secrets';
import { VulnerabilityProvider } from '../../src/scanners/dependencies/providers/vulnerabilityProvider';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
}

describe('M12 Stage 6: Universal End-to-End Regression & Invariants', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('End-to-end universal monorepo fixture detects genuine issues, avoids false positives, and enforces all reporting invariants', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s6-'));
    tempDirs.push(root);

    const synthGhPat = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const synthEnvSecret = 'sk_live_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz123456';

    writeFiles(root, {
      '.gitignore': '.env\nnode_modules\ndist\n',
      'package.json': JSON.stringify({
        name: 'universal-fixture',
        private: true,
        workspaces: ['apps/*'],
      }),
      'package-lock.json': JSON.stringify({
        name: 'universal-fixture',
        lockfileVersion: 3,
        packages: {
          '': { name: 'universal-fixture' },
          'node_modules/vuln-direct': {
            version: '1.0.0',
            integrity: 'sha512-vd',
            dependencies: { 'vuln-trans': '2.0.0' },
          },
          'node_modules/vuln-trans': { version: '2.0.0', integrity: 'sha512-vt' },
          'node_modules/safe-pkg': { version: '3.0.0', integrity: 'sha512-sp' },
        },
      }),
      'apps/web/package.json': JSON.stringify({
        name: '@u/web',
        dependencies: { 'vuln-direct': '^1.0.0' },
      }),
      'apps/web/.env': `STRIPE_KEY=${synthEnvSecret}\nUNUSED_VAR=hello\n`,
      'apps/web/.env.example': 'STRIPE_KEY=\nMISSING_IN_ENV=\n',
      'apps/web/src/config.ts': `
        // Genuine secret
        export const ghToken = "${synthGhPat}";
        // Harmless UI placeholder (must NOT be flagged)
        export const passwordLabel = "Enter your password";
        export const placeholderToken = "YOUR_API_TOKEN_HERE";
      `,
      'apps/web/dist/app.min.js': 'console.log("generated bundle");',
      'apps/web/assets/logo.png': 'PNG_FAKE_BINARY',
      'apps/api/package.json': JSON.stringify({
        name: '@u/api',
        dependencies: { 'safe-pkg': '^3.0.0' },
      }),
      'apps/api/src/users.ts': `
        export function getUser(req: any, db: any) {
          return db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'");
        }
      `,
    });

    const mockProvider: VulnerabilityProvider = {
      name: 'mock-osv',
      async lookupBatch(queries) {
        const advisoriesByPackage = new Map();
        for (const q of queries) {
          if (q.name === 'vuln-direct') {
            advisoriesByPackage.set(`npm:${q.name}@${q.version}`, [
              {
                id: 'GHSA-direct-0001-0001',
                aliases: ['CVE-2025-0001'],
                summary: 'First advisory on vuln-direct',
                ecosystem: 'npm',
                packageName: 'vuln-direct',
                affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.5' }] }],
                affectedVersions: [],
                fixedVersions: ['1.0.5'],
                references: [],
                severity: { normalizedSeverity: 'high', source: 'database_specific' },
              },
              {
                id: 'GHSA-direct-0002-0002',
                aliases: ['CVE-2025-0002'],
                summary: 'Second advisory on vuln-direct',
                ecosystem: 'npm',
                packageName: 'vuln-direct',
                affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.5' }] }],
                affectedVersions: [],
                fixedVersions: ['1.0.5'],
                references: [],
                severity: { normalizedSeverity: 'medium', source: 'database_specific' },
              },
            ]);
          } else if (q.name === 'vuln-trans') {
            advisoriesByPackage.set(`npm:${q.name}@${q.version}`, [
              {
                id: 'GHSA-trans-0003-0003',
                aliases: [],
                summary: 'Transitive vulnerability',
                ecosystem: 'npm',
                packageName: 'vuln-trans',
                affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.1' }] }],
                affectedVersions: [],
                fixedVersions: ['2.0.1'],
                references: [],
                severity: { normalizedSeverity: 'critical', source: 'database_specific' },
              },
            ]);
          } else {
            advisoriesByPackage.set(`npm:${q.name}@${q.version}`, []);
          }
        }
        return {
          status: 'success',
          advisoriesByPackage,
          diagnostics: [],
          unverifiedPackages: [],
        };
      },
    };

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    registry.register(new EnvironmentScanner());
    registry.register(new DependencyScanner({}, mockProvider));
    registry.register(new SastScanner());

    const report = await new ScanEngine(registry).run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      risk: true,
    });

    // 1. Genuine findings present
    expect(report.findings.some((f) => f.scanner === 'secrets' && f.location.file.includes('apps/web/src/config.ts'))).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'sast' && f.ruleId === 'SAST-001' && f.location.file.includes('apps/api/src/users.ts'))).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'DEP-001' && f.metadata?.packageName === 'vuln-trans')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'DEP-002' && f.metadata?.packageName === 'vuln-direct')).toBe(true);

    // 2. False positives absent: no DEP-007 for shared root lockfile; no secret FP on UI label/placeholder; no findings in dist/
    expect(report.findings.filter((f) => f.ruleId === 'DEP-007')).toHaveLength(0);
    expect(report.findings.some((f) => f.title.includes('passwordLabel') || f.redactedEvidence?.includes('Enter your password'))).toBe(false);
    expect(report.findings.some((f) => f.location.file.includes('/dist/'))).toBe(false);

    // 3. Risk & attack-chain invariants: duplicate advisories on vuln-direct do NOT create artificial attack chains
    expect(report.riskAssessment?.status).toBe('success');
    expect(report.riskAssessment?.posture.isComplete).toBe(true);
    expect(report.riskAssessment?.attackChains.some((c) => c.steps.every((s) => s.ruleId.startsWith('DEP-')))).toBe(false);

    // 4. Terminal, JSON, SARIF outputs & secret redaction invariants
    const reporting = new ReportingEngine();
    const term = reporting.generateFromScanReport(report, { format: 'terminal', noColor: true });
    const jsonStr = reporting.generateFromScanReport(report, { format: 'json' });
    const sarifStr = reporting.generateFromScanReport(report, { format: 'sarif' });

    expect(validateJsonReportStructure(JSON.parse(jsonStr))).toEqual({ valid: true, errors: [] });
    expect(validateSarif210Structure(JSON.parse(sarifStr))).toEqual({ valid: true, errors: [] });

    for (const out of [term, jsonStr, sarifStr]) {
      expect(out).not.toContain(synthGhPat);
      expect(out).not.toContain(synthEnvSecret);
    }
  });

  test('CLI invariants: pure JSON/SARIF, exit codes, and incomplete coverage on timeout', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s6-cli-'));
    tempDirs.push(root);
    writeFiles(root, { 'src/a.ts': 'export const ok = 1;\n' });

    const invalidOpt = spawnSync(process.execPath, [CLI_PATH, 'scan', root, '--fail-on', 'invalid'], {
      encoding: 'utf8',
    });
    expect(invalidOpt.status).toBe(2);

    const jsonCli = spawnSync(process.execPath, [CLI_PATH, 'scan', root, '--secrets', '--offline', '--format', 'json'], {
      encoding: 'utf8',
    });
    expect(jsonCli.status).toBe(0);
    expect(() => JSON.parse(jsonCli.stdout)).not.toThrow();

    // Timeout invariant: timedOut scanner marks report partial and risk incomplete
    const okScanner: Scanner = {
      id: 'secrets',
      name: 'Secrets',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        return { findings: [] };
      },
    };
    const hangingScanner: Scanner = {
      id: 'sast',
      name: 'Hanging SAST',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        await new Promise(() => {});
        return { findings: [] };
      },
    };
    const reg = new ScannerRegistry();
    reg.register(okScanner);
    reg.register(hangingScanner);
    const rep = await new ScanEngine(reg).run({
      root,
      scanners: ['secrets', 'sast'],
      risk: true,
      configOverrides: { scannerTimeoutMs: 20, concurrency: 2 },
    });
    expect(rep.overallStatus).toBe('partial');
    expect(rep.riskAssessment?.status).toBe('partial');
    expect(rep.riskAssessment?.posture.isComplete).toBe(false);
  }, 15_000);
});
