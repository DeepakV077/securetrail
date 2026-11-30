// tests/integration/dependencyScanner.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import {
  DependencyScanner,
  VulnerabilityProvider,
  VulnerabilityQuery,
} from '../../src/scanners/dependencies';
import { NormalizedAdvisory } from '../../src/scanners/dependencies/utils/advisoryNormalizer';
import { EnvironmentScanner } from '../../src/scanners/environment';
import { SecretScanner } from '../../src/scanners/secrets';

function createProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-dep-int-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

function makeMockProvider(
  advisoriesByPkgKey: Record<string, NormalizedAdvisory[]>,
  mode: 'success' | 'failed' = 'success'
): VulnerabilityProvider {
  return {
    name: 'mock-osv',
    async lookupBatch(queries: readonly VulnerabilityQuery[], options) {
      if (options?.enabled === false) {
        return {
          status: 'disabled',
          advisoriesByPackage: new Map(),
          diagnostics: ['Lookup disabled'],
          unverifiedPackages: [],
        };
      }
      if (options?.offline) {
        return {
          status: 'offline',
          advisoriesByPackage: new Map(),
          diagnostics: ['Offline mode'],
          unverifiedPackages: [],
        };
      }
      if (mode === 'failed') {
        return {
          status: 'failed',
          advisoriesByPackage: new Map(),
          diagnostics: ['OSV unreachable'],
          unverifiedPackages: queries.map((q) => `${q.ecosystem}:${q.name}@${q.version}`),
          error: 'OSV unreachable',
        };
      }
      const map = new Map<string, NormalizedAdvisory[]>();
      for (const q of queries) {
        const key = `${q.ecosystem}:${q.name}@${q.version}`;
        map.set(key, advisoriesByPkgKey[key] ?? []);
      }
      return {
        status: 'success',
        advisoriesByPackage: map,
        diagnostics: [],
        unverifiedPackages: [],
      };
    },
  };
}

describe('DependencyScanner & ScanEngine Integration (Stage 4)', () => {
  test('reports an orphaned lockfile as unresolved inventory and leaves empty projects complete', async () => {
    const orphaned = createProject({ 'package-lock.json': '{"lockfileVersion":3,"packages":{}}' });
    const mixed = createProject({
      'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
      'requirements.txt': 'requests==2.32.3\n',
    });
    const empty = createProject({ 'README.md': '# No dependency inventory' });
    try {
      const registry = new ScannerRegistry();
      registry.register(new DependencyScanner({}, makeMockProvider({})));
      const engine = new ScanEngine(registry);
      const report = await engine.run({ root: orphaned, scanners: ['dependencies'] });
      expect(report.coverage?.isComplete).toBe(false);
      expect(report.scanners[0].diagnostics).toContainEqual(expect.objectContaining({
        code: 'DEPENDENCY_INVENTORY_UNRESOLVED', file: 'package-lock.json',
      }));
      expect((await engine.run({ root: empty, scanners: ['dependencies'] })).coverage?.isComplete).toBe(true);
      const mixedReport = await engine.run({ root: mixed, scanners: ['dependencies'] });
      expect(mixedReport.coverage).toMatchObject({
        isComplete: false, fileOutcomes: { analyzedFiles: 1, failedFiles: 1 },
      });
    } finally {
      fs.rmSync(orphaned, { recursive: true, force: true });
      fs.rmSync(mixed, { recursive: true, force: true });
      fs.rmSync(empty, { recursive: true, force: true });
    }
  });

  test('detects direct, transitive, multi-version, fixed-version, unmaintained, deprecated, conflict, and integrity findings', async () => {
    const root = createProject({
      'package.json': JSON.stringify({
        name: 'test-app',
        license: 'GPL-3.0',
        dependencies: { express: '^4.18.0', oldpkg: '^1.0.0' },
      }),
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'test-app' },
          'node_modules/express': {
            version: '4.18.2',
            integrity: 'sha512-exp',
            dependencies: { lodash: '4.17.20' },
          },
          'node_modules/lodash': {
            version: '4.17.20',
            integrity: 'sha512-lod1',
          },
          'node_modules/express/node_modules/lodash': {
            version: '4.17.19',
            // missing integrity -> DEP-014
          },
          'node_modules/oldpkg': {
            version: '1.0.0',
            integrity: 'sha512-old',
            deprecated: 'Package is deprecated; use newpkg',
          },
        },
      }),
    });

    const mockProvider = makeMockProvider({
      'npm:express@4.18.2': [
        {
          id: 'GHSA-exp-0001',
          aliases: ['CVE-2024-9991', 'CVE-2024-9992'],
          summary: 'Critical issue in express',
          ecosystem: 'npm',
          packageName: 'express',
          affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.19.2' }] }],
          affectedVersions: [],
          fixedVersions: ['4.19.2'],
          references: ['https://osv.dev/vulnerability/GHSA-exp-0001'],
          severity: { normalizedSeverity: 'critical' },
        },
        // Non-matching range -> must NOT be flagged
        {
          id: 'GHSA-exp-nomatch',
          aliases: [],
          summary: 'Old express 3.x only',
          ecosystem: 'npm',
          packageName: 'express',
          affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '3.0.0' }, { fixed: '3.21.0' }] }],
          affectedVersions: [],
          fixedVersions: ['3.21.0'],
          references: [],
          severity: { normalizedSeverity: 'high' },
        },
      ],
      'npm:lodash@4.17.20': [
        {
          id: 'GHSA-lod-0001',
          aliases: ['CVE-2021-23337'],
          summary: 'Unmaintained command injection in lodash',
          ecosystem: 'npm',
          packageName: 'lodash',
          affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
          affectedVersions: [],
          fixedVersions: ['4.17.21'],
          references: [],
          // No severity provided -> defaults to medium without inventing CVSS
        },
      ],
      'npm:lodash@4.17.19': [
        {
          id: 'GHSA-lod-0001',
          aliases: ['CVE-2021-23337'],
          summary: 'Unmaintained command injection in lodash',
          ecosystem: 'npm',
          packageName: 'lodash',
          affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
          affectedVersions: [],
          fixedVersions: ['4.17.21'],
          references: [],
        },
      ],
    });

    const registry = new ScannerRegistry();
    registry.register(new DependencyScanner({}, mockProvider));
    const engine = new ScanEngine(registry);

    const report = await engine.run({
      root,
      scanners: ['dependencies'],
      dependenciesConfig: { licenseAnalysis: true },
    });

    const rules = new Set(report.findings.map((f) => f.ruleId));
    expect(rules).toContain('DEP-001'); // express critical
    expect(rules).toContain('DEP-003'); // lodash medium (no severity supplied)
    expect(rules).toContain('DEP-005'); // transitive lodash introduced by express
    expect(rules).toContain('DEP-006'); // fixed version available
    expect(rules).toContain('DEP-010'); // deprecated oldpkg
    expect(rules).toContain('DEP-011'); // unmaintained keyword in advisory
    expect(rules).toContain('DEP-012'); // GPL-3.0 license review
    expect(rules).toContain('DEP-013'); // lodash 4.17.19 vs 4.17.20 conflict
    expect(rules).toContain('DEP-014'); // missing integrity on lodash 4.17.19

    // Non-matching range must not be emitted
    expect(report.findings.some((f) => f.title.includes('GHSA-exp-nomatch'))).toBe(false);

    // Both vulnerable lodash versions preserved distinctly
    const lodashVulns = report.findings.filter(
      (f) => f.ruleId === 'DEP-003' && f.title.includes('lodash@')
    );
    expect(lodashVulns).toHaveLength(2);
  });

  test('handles missing lockfile (DEP-007), malformed lockfile (DEP-008), and unsupported lockfile', async () => {
    const noLockRoot = createProject({
      'package.json': JSON.stringify({ name: 'nolock', dependencies: { ms: '^2.1.0' } }),
    });
    const registry = new ScannerRegistry();
    registry.register(new DependencyScanner({}, makeMockProvider({})));
    const engine = new ScanEngine(registry);

    const r1 = await engine.run({ root: noLockRoot, scanners: ['dependencies'] });
    expect(r1.findings.some((f) => f.ruleId === 'DEP-007')).toBe(true);

    const badLockRoot = createProject({
      'package.json': JSON.stringify({ name: 'badlock', dependencies: { ms: '^2.1.0' } }),
      'package-lock.json': '{invalid',
    });
    const r2 = await engine.run({ root: badLockRoot, scanners: ['dependencies'] });
    expect(r2.overallStatus).toBe('partial');
    expect(r2.findings.some((f) => f.ruleId === 'DEP-008')).toBe(true);

    const unsupLockRoot = createProject({
      'package.json': JSON.stringify({ name: 'unsuplock', dependencies: { ms: '^2.1.0' } }),
      'package-lock.json': JSON.stringify({ lockfileVersion: 99, packages: {} }),
    });
    const r3 = await engine.run({ root: unsupLockRoot, scanners: ['dependencies'] });
    expect(r3.overallStatus).toBe('partial');
    expect(r3.findings.some((f) => f.ruleId === 'DEP-008')).toBe(true);
  });

  test('handles OSV failure honestly as partial, and supports offline/disabled lookup', async () => {
    const root = createProject({
      'package.json': JSON.stringify({ name: 'app', dependencies: { ms: '^2.1.0' } }),
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'app' },
          'node_modules/ms': { version: '2.1.3', integrity: 'sha512-ms' },
        },
      }),
    });

    const failRegistry = new ScannerRegistry();
    failRegistry.register(new DependencyScanner({}, makeMockProvider({}, 'failed')));
    const failReport = await new ScanEngine(failRegistry).run({ root, scanners: ['dependencies'] });
    expect(failReport.overallStatus).toBe('partial');
    expect(failReport.scanners[0].status).toBe('partial');
    expect(failReport.scanners[0].diagnostics.some((d) => d.code === 'VULN_LOOKUP_FAILED')).toBe(true);

    const offRegistry = new ScannerRegistry();
    offRegistry.register(new DependencyScanner({}, makeMockProvider({})));
    const offReport = await new ScanEngine(offRegistry).run({
      root,
      scanners: ['dependencies'],
      offline: true,
    });
    expect(offReport.overallStatus).toBe('success');
    expect(offReport.scanners[0].diagnostics.some((d) => d.code === 'VULN_LOOKUP_OFFLINE')).toBe(true);
  });

  test('runs SecretScanner, EnvironmentScanner, and DependencyScanner together', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const root = createProject({
      '.gitignore': 'node_modules/\n',
      '.env': `GITHUB_TOKEN=${synthGh}\n`,
      '.env.example': 'GITHUB_TOKEN=\n',
      'src/app.ts': 'export const tok = process.env.GITHUB_TOKEN;\n',
      'package.json': JSON.stringify({ name: 'combined', dependencies: { ms: '^2.1.0' } }),
      'package-lock.json': JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'combined' },
          'node_modules/ms': { version: '2.1.3', integrity: 'sha512-ms' },
        },
      }),
    });

    const registry = new ScannerRegistry();
    registry.register(new SecretScanner());
    registry.register(new EnvironmentScanner());
    registry.register(new DependencyScanner({}, makeMockProvider({})));

    const report = await new ScanEngine(registry).run({
      root,
      scanners: ['secrets', 'environment', 'dependencies'],
    });

    expect(report.overallStatus).toBe('success');
    expect(report.scanners).toHaveLength(3);
    expect(report.findings.some((f) => f.scanner === 'secrets')).toBe(true);
    expect(report.findings.some((f) => f.scanner === 'environment')).toBe(true);
    expect(JSON.stringify(report)).not.toContain(synthGh);
  });
});
