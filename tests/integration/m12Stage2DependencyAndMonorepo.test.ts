// tests/integration/m12Stage2DependencyAndMonorepo.test.ts
// M12 Stage 2: OSV Bounded Concurrency, Deduplication, Caching & Monorepo Lockfile Resolution

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { DependencyScanner } from '../../src/scanners/dependencies/scanner';
import { FetchLike, OsvProvider } from '../../src/scanners/dependencies/providers/osvProvider';
import { VulnerabilityCache } from '../../src/scanners/dependencies/utils/cache';

function makeTempDir(prefix = 'securetrail-m12-s2-'): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJson(filePath: string, obj: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(obj, null, 2), 'utf8');
}

function writeText(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, 'utf8');
}

function makeVulnPayload(id: string, pkgName: string, fixedVersion = '9.9.9') {
  return {
    id,
    aliases: [`CVE-2025-${id.slice(-4)}`],
    summary: `Advisory ${id} for ${pkgName}`,
    database_specific: { severity: 'HIGH' },
    affected: [
      {
        package: { name: pkgName, ecosystem: 'npm' },
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: fixedVersion }] }],
      },
    ],
  };
}

describe('M12 Stage 2: OSV Performance & Monorepo Lockfile Resolution', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('OSV bounded concurrency, deduplication, and deterministic ordering under out-of-order responses', async () => {
    let activeDetailCalls = 0;
    let maxObservedConcurrency = 0;
    const detailCallsById = new Map<string, number>();

    const mockFetch: FetchLike = async (url) => {
      if (url.endsWith('/v1/querybatch')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              results: [
                {
                  vulns: [
                    { id: 'GHSA-0001-0001-0001', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0002-0002-0002', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0003-0003-0003', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0004-0004-0004', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0005-0005-0005', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0006-0006-0006', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0007-0007-0007', modified: '2025-01-01T00:00:00Z' },
                  ],
                },
                // Second package shares GHSA-0001 and GHSA-0002
                {
                  vulns: [
                    { id: 'GHSA-0001-0001-0001', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0002-0002-0002', modified: '2025-01-01T00:00:00Z' },
                  ],
                },
              ],
            }),
        };
      }

      const id = decodeURIComponent(url.split('/v1/vulns/')[1]);
      detailCallsById.set(id, (detailCallsById.get(id) ?? 0) + 1);
      activeDetailCalls++;
      maxObservedConcurrency = Math.max(maxObservedConcurrency, activeDetailCalls);

      // Reverse delay so later IDs resolve earlier (tests deterministic ordering)
      const num = Number(id.slice(-1));
      await new Promise((r) => setTimeout(r, (8 - num) * 4));
      activeDetailCalls--;

      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(makeVulnPayload(id, 'pkg-a')),
      };
    };

    const provider = new OsvProvider({ fetchFn: mockFetch, retryBaseDelayMs: 1 });
    const res = await provider.lookupBatch(
      [
        { ecosystem: 'npm', name: 'pkg-a', version: '1.0.0' },
        { ecosystem: 'npm', name: 'pkg-b', version: '2.0.0' },
      ],
      { maxConcurrency: 3 }
    );

    expect(res.status).toBe('success');
    expect(maxObservedConcurrency).toBeLessThanOrEqual(3);
    expect(maxObservedConcurrency).toBeGreaterThan(1);

    // Deduplication: 7 unique IDs -> exactly 7 detail calls total (not 9)
    expect(Array.from(detailCallsById.values()).reduce((a, b) => a + b, 0)).toBe(7);
    expect(detailCallsById.get('GHSA-0001-0001-0001')).toBe(1);

    // Deterministic ordering preserved
    const pkgAAdvs = res.advisoriesByPackage.get('npm:pkg-a@1.0.0')!;
    expect(pkgAAdvs.map((a) => a.id)).toEqual([
      'GHSA-0001-0001-0001',
      'GHSA-0002-0002-0002',
      'GHSA-0003-0003-0003',
      'GHSA-0004-0004-0004',
      'GHSA-0005-0005-0005',
      'GHSA-0006-0006-0006',
      'GHSA-0007-0007-0007',
    ]);
    expect(res.advisoriesByPackage.get('npm:pkg-b@2.0.0')!.map((a) => a.id)).toEqual([
      'GHSA-0001-0001-0001',
      'GHSA-0002-0002-0002',
    ]);
  });

  test('OSV cache hits, TTL expiration, non-poisoning on failure, and partial results', async () => {
    let queryBatchCalls = 0;
    let detailCalls = 0;
    let failDetail = true;

    const mockFetch: FetchLike = async (url) => {
      if (url.endsWith('/v1/querybatch')) {
        queryBatchCalls++;
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              results: [
                { vulns: [{ id: 'GHSA-1111-1111-1111', modified: '2025-01-01T00:00:00Z' }] },
                { vulns: [{ id: 'GHSA-2222-2222-2222', modified: '2025-01-01T00:00:00Z' }] },
              ],
            }),
        };
      }
      detailCalls++;
      if (url.includes('GHSA-1111-1111-1111') && failDetail) {
        return { ok: false, status: 500, text: async () => 'server error' };
      }
      const id = decodeURIComponent(url.split('/v1/vulns/')[1]);
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(makeVulnPayload(id, id.includes('1111') ? 'a' : 'b')),
      };
    };

    const cache = new VulnerabilityCache<never[]>({ ttlMs: 250 });
    const detailCache = new VulnerabilityCache<Record<string, unknown>>({ ttlMs: 250 });
    const provider = new OsvProvider({
      fetchFn: mockFetch,
      cache: cache as never,
      detailCache,
      retryBaseDelayMs: 1,
    });

    // First call: GHSA-1111 fails, GHSA-2222 succeeds -> status: 'partial', pkg 'a' NOT cached, pkg 'b' cached
    const r1 = await provider.lookupBatch([
      { ecosystem: 'npm', name: 'a', version: '1.0.0' },
      { ecosystem: 'npm', name: 'b', version: '1.0.0' },
    ]);
    expect(r1.status).toBe('partial');
    expect(r1.unverifiedPackages).toContain('npm:a@1.0.0');
    expect(r1.advisoriesByPackage.get('npm:b@1.0.0')).toHaveLength(1);
    expect(cache.get('npm:a@1.0.0')).toBeUndefined();
    expect(cache.get('npm:b@1.0.0')).toBeDefined();

    // Second call before TTL: only 'a' is queried (cache hit for 'b'), now succeeds
    failDetail = false;
    const prevBatchCalls = queryBatchCalls;
    const r2 = await provider.lookupBatch([
      { ecosystem: 'npm', name: 'a', version: '1.0.0' },
      { ecosystem: 'npm', name: 'b', version: '1.0.0' },
    ]);
    expect(r2.status).toBe('success');
    expect(queryBatchCalls).toBe(prevBatchCalls + 1);

    // Third call before TTL: both cached -> 0 HTTP requests
    const callsBeforeHit = queryBatchCalls + detailCalls;
    const r3 = await provider.lookupBatch([
      { ecosystem: 'npm', name: 'a', version: '1.0.0' },
      { ecosystem: 'npm', name: 'b', version: '1.0.0' },
    ]);
    expect(r3.status).toBe('success');
    expect(queryBatchCalls + detailCalls).toBe(callsBeforeHit);

    // Wait for TTL expiry -> refreshes from network
    await new Promise((r) => setTimeout(r, 300));
    const r4 = await provider.lookupBatch([
      { ecosystem: 'npm', name: 'a', version: '1.0.0' },
    ]);
    expect(r4.status).toBe('success');
    expect(queryBatchCalls).toBeGreaterThan(prevBatchCalls + 1);
  });

  test('OSV AbortSignal cancels detail hydration and stops scheduling remaining work', async () => {
    const controller = new AbortController();
    let detailAttempts = 0;

    const mockFetch: FetchLike = async (url) => {
      if (url.endsWith('/v1/querybatch')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              results: [
                {
                  vulns: [
                    { id: 'GHSA-0001-0001-0001', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0002-0002-0002', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0003-0003-0003', modified: '2025-01-01T00:00:00Z' },
                    { id: 'GHSA-0004-0004-0004', modified: '2025-01-01T00:00:00Z' },
                  ],
                },
              ],
            }),
        };
      }
      detailAttempts++;
      controller.abort('cancelled');
      return { ok: false, status: 500, text: async () => 'aborted' };
    };

    const provider = new OsvProvider({ fetchFn: mockFetch, retryBaseDelayMs: 5 });
    const res = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'lodash', version: '4.17.20' }],
      { maxConcurrency: 1, abortSignal: controller.signal }
    );

    expect(detailAttempts).toBe(1);
    expect(res.status).not.toBe('success');
    expect(res.unverifiedPackages).toContain('npm:lodash@4.17.20');
  });

  test('Monorepo root package-lock.json resolves child workspaces without false DEP-007 and attributes findings accurately', async () => {
    const root = makeTempDir();
    tempDirs.push(root);

    writeJson(path.join(root, 'package.json'), {
      name: 'npm-monorepo',
      private: true,
      workspaces: ['apps/*'],
    });
    writeJson(path.join(root, 'package-lock.json'), {
      name: 'npm-monorepo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'npm-monorepo' },
        'node_modules/vuln-web': { version: '1.0.0', integrity: 'sha512-abc' },
        'node_modules/safe-api': { version: '2.0.0', integrity: 'sha512-def' },
      },
    });
    writeJson(path.join(root, 'apps/web/package.json'), {
      name: '@mono/web',
      dependencies: { 'vuln-web': '^1.0.0' },
    });
    writeJson(path.join(root, 'apps/api/package.json'), {
      name: '@mono/api',
      dependencies: { 'safe-api': '^2.0.0' },
    });

    const mockProvider = {
      name: 'mock',
      async lookupBatch(queries: ReadonlyArray<{ ecosystem: 'npm'; name: string; version: string }>) {
        const advisoriesByPackage = new Map();
        for (const q of queries) {
          if (q.name === 'vuln-web') {
            advisoriesByPackage.set(`npm:${q.name}@${q.version}`, [
              {
                id: 'GHSA-web-0001-0001',
                aliases: [],
                summary: 'Web vulnerability',
                ecosystem: 'npm',
                packageName: 'vuln-web',
                affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }],
                affectedVersions: [],
                fixedVersions: ['1.0.1'],
                references: [],
                severity: { normalizedSeverity: 'high', source: 'database_specific' },
              },
            ]);
          } else {
            advisoriesByPackage.set(`npm:${q.name}@${q.version}`, []);
          }
        }
        return { status: 'success' as const, advisoriesByPackage, diagnostics: [], unverifiedPackages: [] };
      },
    };

    const reg = new ScannerRegistry();
    reg.register(new DependencyScanner({}, mockProvider));
    const report = await new ScanEngine(reg).run({ root, scanners: ['dependencies'] });

    expect(report.findings.filter((f) => f.ruleId === 'DEP-007')).toHaveLength(0);
    const vulnFindings = report.findings.filter((f) => f.ruleId === 'DEP-002');
    expect(vulnFindings).toHaveLength(1);
    expect(vulnFindings[0].location.file).toBe('apps/web/package.json');
    expect(vulnFindings[0].metadata?.lockfilePath).toBe('package-lock.json');
  });

  test('Monorepo root pnpm-lock.yaml (pnpm-workspace.yaml) and yarn.lock resolve child workspaces without false DEP-007', async () => {
    const pnpmRoot = makeTempDir('st-pnpm-');
    const yarnRoot = makeTempDir('st-yarn-');
    tempDirs.push(pnpmRoot, yarnRoot);

    writeJson(path.join(pnpmRoot, 'package.json'), { name: 'pnpm-mono', private: true });
    writeText(path.join(pnpmRoot, 'pnpm-workspace.yaml'), "packages:\n  - 'packages/*'\n");
    writeText(
      path.join(pnpmRoot, 'pnpm-lock.yaml'),
      "lockfileVersion: '9.0'\n\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-xyz}\n"
    );
    writeJson(path.join(pnpmRoot, 'packages/core/package.json'), {
      name: '@pnpm/core',
      dependencies: { ms: '^2.1.3' },
    });

    writeJson(path.join(yarnRoot, 'package.json'), {
      name: 'yarn-mono',
      private: true,
      workspaces: ['packages/*'],
    });
    writeText(
      path.join(yarnRoot, 'yarn.lock'),
      '# yarn lockfile v1\n\nms@^2.1.3:\n  version "2.1.3"\n  integrity sha512-xyz\n'
    );
    writeJson(path.join(yarnRoot, 'packages/ui/package.json'), {
      name: '@yarn/ui',
      dependencies: { ms: '^2.1.3' },
    });

    const reg = new ScannerRegistry();
    reg.register(new DependencyScanner());
    const engine = new ScanEngine(reg);

    const pnpmReport = await engine.run({ root: pnpmRoot, scanners: ['dependencies'], offline: true });
    expect(pnpmReport.findings.filter((f) => f.ruleId === 'DEP-007')).toHaveLength(0);

    const yarnReport = await engine.run({ root: yarnRoot, scanners: ['dependencies'], offline: true });
    expect(yarnReport.findings.filter((f) => f.ruleId === 'DEP-007')).toHaveLength(0);
  });

  test('Independent nested lockfile, nested monorepo, missing lockfile (DEP-007), and ambiguous lockfiles', async () => {
    const root = makeTempDir('st-mixed-mono-');
    tempDirs.push(root);

    // Root workspace with ambiguous lockfiles (package-lock.json + yarn.lock)
    writeJson(path.join(root, 'package.json'), {
      name: 'root-mono',
      private: true,
      workspaces: ['apps/*'],
    });
    writeJson(path.join(root, 'package-lock.json'), {
      name: 'root-mono',
      lockfileVersion: 3,
      packages: { '': { name: 'root-mono' } },
    });
    writeText(path.join(root, 'yarn.lock'), '# yarn lockfile v1\n');

    // Independent nested workspace with its own pnpm-lock.yaml
    writeJson(path.join(root, 'apps/legacy/package.json'), { name: 'legacy', dependencies: {} });
    writeText(path.join(root, 'apps/legacy/pnpm-lock.yaml'), "lockfileVersion: '9.0'\npackages:\n");

    // Nested monorepo inside sub-mono/
    writeJson(path.join(root, 'sub-mono/package.json'), {
      name: 'sub-mono',
      private: true,
      workspaces: ['pkgs/*'],
    });
    writeText(path.join(root, 'sub-mono/yarn.lock'), '# yarn lockfile v1\n');
    writeJson(path.join(root, 'sub-mono/pkgs/a/package.json'), { name: 'sub-a', dependencies: {} });

    // Standalone package NOT in root workspaces and with NO lockfile -> genuine DEP-007
    writeJson(path.join(root, 'tools/untracked-cli/package.json'), {
      name: 'untracked-cli',
      dependencies: { ms: '^2.1.3' },
    });

    const reg = new ScannerRegistry();
    reg.register(new DependencyScanner());
    const report = await new ScanEngine(reg).run({ root, scanners: ['dependencies'], offline: true });

    const dep007 = report.findings.filter((f) => f.ruleId === 'DEP-007');
    expect(dep007).toHaveLength(1);
    expect(dep007[0].location.file).toBe('tools/untracked-cli/package.json');

    const depScanner = report.scanners.find((s) => s.scannerId === 'dependencies')!;
    expect(depScanner.diagnostics.some((d) => d.code === 'AMBIGUOUS_LOCKFILE')).toBe(true);
  });
});
