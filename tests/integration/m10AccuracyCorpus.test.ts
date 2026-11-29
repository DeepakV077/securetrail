// tests/integration/m10AccuracyCorpus.test.ts
// M10 Labeled Positive, Negative & Boundary Regression Corpus (Workstreams A-I).

import { execFileSync, spawnSync } from 'child_process';
import chalk from 'chalk';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { discoverProjects } from '../../src/core/workspace/projectDiscovery';
import { scanFile } from '../../src/scanner/sourceScanner';
import { DependencyScanner } from '../../src/scanners/dependencies/scanner';
import { VulnerabilityProvider } from '../../src/scanners/dependencies/providers/vulnerabilityProvider';
import { EnvironmentScanner } from '../../src/scanners/environment/scanner';
import { SecretScanner } from '../../src/scanners/secrets/scanner';
import { printTableReport, truncatePathLeft } from '../../src/reporter/tableReporter';
import { formatTerminalReport } from '../../src/reporting/reporters/terminal/terminalReporter';
import { hasBinaryMagicBytes } from '../../src/utils/filesystem/fileClassifier';
import { walkFilesSafe } from '../../src/utils/filesystem/safeFs';
import { inspectGitContext } from '../../src/utils/git/gitContext';
import { AnalysisResult } from '../../src/types';
import { NormalizedReport } from '../../src/reporting/types';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('M10 Regression Corpus — Accuracy, Context & Trustworthiness', () => {
  test('Workstream A: Git-tracked vs Git-ignored .env and test-fixture contextualization', async () => {
    const dir = makeTempDir('st-m10-git-');
    try {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });

      const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
      const synthAws = 'AKIA' + '9KMP2XQ8VL4NR7WZ';

      fs.writeFileSync(path.join(dir, '.gitignore'), '.env.local\n');
      fs.writeFileSync(path.join(dir, '.env.tracked'), `GITHUB_TOKEN=${synthGh}\n`);
      fs.writeFileSync(
        path.join(dir, '.env.local'),
        `AWS_ACCESS_KEY_ID=${synthAws}\nLOCAL_PASSWORD=myLocalDevPass99\n`
      );
      fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
      fs.writeFileSync(
        path.join(dir, 'tests', 'auth.test.ts'),
        `const mockPass = "superSecretMockPassword123";\nconst realLeak = "${synthGh}";\n`
      );

      execFileSync('git', ['add', '.gitignore', '.env.tracked'], { cwd: dir, stdio: 'ignore' });

      const scanner = new SecretScanner();
      const out = await scanner.scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: {
          scanners: ['secrets'],
          excludeDirs: ['node_modules', '.git'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });

      const trackedFinding = out.findings.find((f) => f.location.file.endsWith('.env.tracked'));
      expect(trackedFinding).toBeDefined();
      expect(trackedFinding?.severity).toBe('critical');
      expect(trackedFinding?.metadata?.gitStatus).toBe('tracked');
      expect(trackedFinding?.metadata?.contextClassification).toBe('git_tracked_env');

      const ignoredProvider = out.findings.find(
        (f) => f.location.file.endsWith('.env.local') && f.ruleId === 'SEC-SECRET-001'
      );
      expect(ignoredProvider).toBeDefined();
      expect(ignoredProvider?.severity).toBe('medium'); // critical -> medium on gitignored .env
      expect(ignoredProvider?.metadata?.gitStatus).toBe('ignored');
      expect(ignoredProvider?.metadata?.contextClassification).toBe('gitignored_env');

      const testRealLeak = out.findings.find(
        (f) => f.location.file.endsWith('auth.test.ts') && f.ruleId === 'SEC-SECRET-003'
      );
      expect(testRealLeak).toBeDefined();
      expect(testRealLeak?.severity).toBe('critical');

      // Evidence must never contain raw secret
      for (const f of out.findings) {
        expect(f.evidence).not.toContain(synthGh);
        expect(f.evidence).not.toContain(synthAws);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Workstream B: Monorepo project boundaries isolate frontend and backend environments', async () => {
    const dir = makeTempDir('st-m10-mono-');
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'mono', private: true, workspaces: ['backend', 'frontend'] })
      );
      fs.mkdirSync(path.join(dir, 'backend', 'src'), { recursive: true });
      fs.mkdirSync(path.join(dir, 'frontend', 'src'), { recursive: true });

      fs.writeFileSync(
        path.join(dir, 'backend', 'package.json'),
        JSON.stringify({ name: 'backend', dependencies: { express: '4.18.0' } })
      );
      fs.writeFileSync(path.join(dir, 'backend', '.env'), 'DB_URL=postgres://localhost/app\n');
      fs.writeFileSync(path.join(dir, 'backend', 'src', 'server.ts'), 'export const d = process.env.DB_URL;\n');

      fs.writeFileSync(
        path.join(dir, 'frontend', 'package.json'),
        JSON.stringify({ name: 'frontend', dependencies: { vite: '5.0.0' } })
      );
      fs.writeFileSync(path.join(dir, 'frontend', '.env'), 'VITE_API=https://api.example.com\n');
      fs.writeFileSync(path.join(dir, 'frontend', 'src', 'app.ts'), 'export const a = import.meta.env.VITE_API;\n');

      const walk = await walkFilesSafe(dir, { excludeDirs: ['node_modules'] });
      const scopes = discoverProjects(dir, walk.files);
      expect(scopes.map((s) => s.relRoot)).toEqual(['backend', 'frontend']);

      const envScanner = new EnvironmentScanner();
      const out = await envScanner.scan({
        projectRoot: dir,
        files: walk.files,
        fileDiagnostics: [],
        config: {
          scanners: ['environment'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });

      // Neither DB_URL nor VITE_API should be reported dead or missing across projects
      const deadOrMissing = out.findings.filter(
        (f) => f.ruleId === 'ENV-017' || f.ruleId === 'ENV-018'
      );
      expect(deadOrMissing).toHaveLength(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Workstream C: Resolves literal requireEnv/getEnv/readEnv wrappers and flags dynamic expressions', () => {
    const dir = makeTempDir('st-m10-wrap-');
    try {
      const file = path.join(dir, 'config.ts');
      fs.writeFileSync(
        file,
        `
        function requireEnv(name: string) {
          const v = process.env[name];
          if (!v) throw new Error('missing');
          return v;
        }
        const getEnv = (k: string) => process.env[k];
        export const a = requireEnv("SUPABASE_URL");
        export const b = getEnv("STRIPE_KEY");
        export const c = readEnv("PORT");
        export const d = import.meta.env["VITE_PUBLIC_URL"];
        export const dyn = requireEnv(prefix + "_KEY");
        `
      );

      const usages = scanFile(file);
      const staticKeys = usages.filter((u) => !u.isDynamic).map((u) => u.key);
      expect(staticKeys).toEqual(
        expect.arrayContaining(['SUPABASE_URL', 'STRIPE_KEY', 'PORT', 'VITE_PUBLIC_URL'])
      );
      const dynamicUsages = usages.filter((u) => u.isDynamic);
      expect(dynamicUsages.length).toBeGreaterThanOrEqual(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Workstream D: Skips large binary assets without FILE_TOO_LARGE while keeping SVG text scanning', async () => {
    const dir = makeTempDir('st-m10-bin-');
    try {
      fs.mkdirSync(path.join(dir, 'assets'), { recursive: true });
      const bigPng = path.join(dir, 'assets', 'hero.png');
      const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      fs.writeFileSync(bigPng, Buffer.concat([pngHeader, Buffer.alloc(1024 * 1024 + 128, 0x41)]));
      fs.writeFileSync(path.join(dir, 'assets', 'font.woff2'), Buffer.alloc(1024 * 1024 + 64, 0x42));
      fs.writeFileSync(path.join(dir, 'assets', 'photo.webp'), Buffer.alloc(1024 * 1024 + 64, 0x43));

      const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
      const svgFile = path.join(dir, 'assets', 'icon.svg');
      fs.writeFileSync(svgFile, `<svg data-token="${synthGh}"></svg>\n`);

      expect(hasBinaryMagicBytes(pngHeader)).toBe(true);

      const walk = await walkFilesSafe(dir, { maxFileSizeBytes: 1024 * 1024 });
      expect(walk.diagnostics.filter((d) => d.code === 'FILE_TOO_LARGE')).toHaveLength(0);
      expect(walk.files.some((f) => f.endsWith('icon.svg'))).toBe(true);

      const secretOut = await new SecretScanner().scan({
        projectRoot: dir,
        files: walk.files,
        fileDiagnostics: [],
        config: {
          scanners: ['secrets'],
          excludeDirs: [],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      expect(secretOut.findings.some((f) => f.location.file.endsWith('icon.svg'))).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Workstream E: Dependency scanner provides parent-upgrade remediation metadata and flags OSV failure as partial', async () => {
    const dir = makeTempDir('st-m10-dep-');
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { express: '^4.18.0' } })
      );
      fs.writeFileSync(
        path.join(dir, 'package-lock.json'),
        JSON.stringify({
          name: 'app',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { express: '^4.18.0' } },
            'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1.20.1' } },
            'node_modules/body-parser': { version: '1.20.1' },
          },
        })
      );

      const mockProvider: VulnerabilityProvider = {
        name: 'mock-osv',
        async lookupBatch() {
          return {
            status: 'success',
            diagnostics: [],
            unverifiedPackages: [],
            advisoriesByPackage: new Map([
              [
                'npm:body-parser@1.20.1',
                [
                  {
                    id: 'GHSA-test-0001',
                    aliases: ['CVE-2024-0001'],
                    ecosystem: 'npm',
                    packageName: 'body-parser',
                    summary: 'Test transitive advisory',
                    severity: { normalizedSeverity: 'high' },
                    affectedRanges: [],
                    affectedVersions: ['1.20.1'],
                    fixedVersions: ['1.20.3'],
                    references: [],
                  },
                ],
              ],
            ]),
          };
        },
      };

      const depOut = await new DependencyScanner({}, mockProvider).scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: {
          scanners: ['dependencies'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });

      const vuln = depOut.findings.find((f) => f.ruleId === 'DEP-002');
      expect(vuln).toBeDefined();
      expect(vuln?.metadata?.remediationType).toBe('parent_upgrade');
      expect(vuln?.metadata?.parentPackage).toBe('express');
      expect(vuln?.metadata?.dependencyPaths).toEqual([['express@4.18.2', 'body-parser@1.20.1']]);
      expect(vuln?.remediation).toContain('express');

      const failingProvider: VulnerabilityProvider = {
        name: 'failing-osv',
        async lookupBatch() {
          return {
            status: 'failed',
            diagnostics: ['OSV unreachable'],
            unverifiedPackages: ['npm:body-parser@1.20.1'],
            advisoriesByPackage: new Map(),
          };
        },
      };
      const failedOut = await new DependencyScanner({}, failingProvider).scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: {
          scanners: ['dependencies'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      expect(failedOut.partial).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Workstreams F/H: Narrow-terminal path truncation and INCOMPLETE coverage indicator', () => {
    const truncated = truncatePathLeft('src/very/deeply/nested/packages/backend/src/config.ts', 28);
    expect(truncated.length).toBeLessThanOrEqual(28);
    expect(truncated.startsWith('...')).toBe(true);
    expect(truncated).toContain('config.ts');

    const origCols = process.stdout.columns;
    Object.defineProperty(process.stdout, 'columns', { value: 60, configurable: true });
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => undefined);
    try {
      const legacyRes: AnalysisResult = {
        framework: 'node',
        projectRoot: '/repo',
        healthy: [],
        dead: [],
        missing: [
          {
            key: 'VERY_LONG_ENV_VARIABLE_KEY_NAME',
            file: '/repo/packages/backend/src/deeply/nested/service.ts',
            line: 42,
            column: 10,
            isDynamic: false,
            accessPattern: 'process.env.VERY_LONG_ENV_VARIABLE_KEY_NAME',
          },
        ],
        dynamic: [],
        warnings: [],
        empty: [],
        duplicates: [],
        exampleMismatches: [],
        securityIssues: [],
        allDeclared: [],
        allUsages: [],
      };
      expect(() => printTableReport(legacyRes, true)).not.toThrow();
    } finally {
      logSpy.mockRestore();
      Object.defineProperty(process.stdout, 'columns', { value: origCols, configurable: true });
    }

    const partialReport: NormalizedReport = {
      schemaVersion: '1.0.0',
      tool: { name: 'SecureTrail', version: '1.1.0' },
      scan: {
        target: '.',
        status: 'partial',
        hasFailures: true,
        timestamp: '2026-11-28T00:00:00.000Z',
        durationMs: 12,
        scanners: [
          {
            scannerId: 'dependencies',
            scannerName: 'Dependency Vulnerability Scanner',
            scannerVersion: '1.2.0',
            status: 'partial',
            durationMs: 12,
            findingsCount: 0,
            error: null,
          },
        ],
      },
      summary: {
        totalFindings: 0,
        bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        byScanner: { secrets: 0, environment: 0, dependencies: 0, sast: 0 },
      },
      findings: [],
      riskAssessment: null,
      diagnostics: [],
    };
    const termOut = formatTerminalReport(partialReport, { noColor: true });
    expect(termOut).toContain('PARTIAL');
    expect(termOut).toContain('Coverage:  INCOMPLETE');
  });

  test('Audit Fixes — Env wrapper precision, shared root .env in monorepo, sequential & independent dep paths, magic-byte PNG.dat, gitignored test_fixture, ANSI truncation, nested git & --fail-on-incomplete', async () => {
    // 1. Env wrapper precision: requireEnv/getEnv/env.get accepted; config.get & bare env() rejected
    const wrapDir = makeTempDir('st-m10-wrap2-');
    try {
      const f = path.join(wrapDir, 'app.ts');
      fs.writeFileSync(
        f,
        `
        export const a = requireEnv("SUPABASE_URL");
        export const b = getEnv("DATABASE_URL");
        export const c = env.get("API_KEY");
        export const bad1 = config.get("database.host");
        export const bad2 = env("development");
        export const dyn = requireEnv(varName);
        `
      );
      const usages = scanFile(f);
      const keys = usages.filter((u) => !u.isDynamic).map((u) => u.key);
      expect(keys).toEqual(expect.arrayContaining(['SUPABASE_URL', 'DATABASE_URL', 'API_KEY']));
      expect(keys).not.toContain('database.host');
      expect(keys).not.toContain('development');
      expect(usages.some((u) => u.isDynamic)).toBe(true);
    } finally {
      fs.rmSync(wrapDir, { recursive: true, force: true });
    }

    // 2. Monorepo shared root .env + child isolation + unused root var
    const monoDir = makeTempDir('st-m10-monoshared-');
    try {
      fs.writeFileSync(
        path.join(monoDir, 'package.json'),
        JSON.stringify({ name: 'mono', private: true, workspaces: ['backend', 'frontend'] })
      );
      fs.writeFileSync(
        path.join(monoDir, '.env'),
        'SHARED_BACKEND=1\nSHARED_FRONTEND=2\nROOT_UNUSED=3\nOVERRIDE_ME=root\n'
      );
      fs.writeFileSync(
        path.join(monoDir, '.env.example'),
        'SHARED_BACKEND=\nSHARED_FRONTEND=\nROOT_UNUSED=\n'
      );
      fs.mkdirSync(path.join(monoDir, 'backend', 'src'), { recursive: true });
      fs.mkdirSync(path.join(monoDir, 'frontend', 'src'), { recursive: true });
      fs.writeFileSync(path.join(monoDir, 'backend', 'package.json'), JSON.stringify({ name: 'backend' }));
      fs.writeFileSync(path.join(monoDir, 'backend', '.env'), 'OVERRIDE_ME=backend\nBACKEND_ONLY=4\n');
      fs.writeFileSync(
        path.join(monoDir, 'backend', 'src', 'index.ts'),
        'process.env.SHARED_BACKEND; process.env.OVERRIDE_ME; process.env.BACKEND_ONLY;\n'
      );
      fs.writeFileSync(path.join(monoDir, 'frontend', 'package.json'), JSON.stringify({ name: 'frontend' }));
      fs.writeFileSync(path.join(monoDir, 'frontend', '.env'), 'FRONTEND_ONLY=5\n');
      fs.writeFileSync(
        path.join(monoDir, 'frontend', 'src', 'index.ts'),
        'process.env.SHARED_FRONTEND; process.env.FRONTEND_ONLY;\n'
      );

      const walk = await walkFilesSafe(monoDir, { excludeDirs: ['node_modules'] });
      const envOut = await new EnvironmentScanner().scan({
        projectRoot: monoDir,
        files: walk.files,
        fileDiagnostics: [],
        config: {
          scanners: ['environment'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      const unusedDescriptions = envOut.findings.filter((f) => f.ruleId === 'ENV-020').map((f) => f.description);
      expect(unusedDescriptions.some((d) => d.includes('ROOT_UNUSED'))).toBe(true);
      expect(unusedDescriptions.some((d) => d.includes('SHARED_BACKEND'))).toBe(false);
      expect(unusedDescriptions.some((d) => d.includes('SHARED_FRONTEND'))).toBe(false);
      expect(envOut.findings.filter((f) => f.ruleId === 'ENV-022')).toHaveLength(0);
    } finally {
      fs.rmSync(monoDir, { recursive: true, force: true });
    }

    // 3. Dependency independent paths vs genuine sequential chain + distinct groupKey
    const depDir = makeTempDir('st-m10-deppath-');
    try {
      fs.writeFileSync(
        path.join(depDir, 'package.json'),
        JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { express: '4.18.2', compression: '1.7.4' } })
      );
      fs.writeFileSync(
        path.join(depDir, 'package-lock.json'),
        JSON.stringify({
          name: 'app',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { express: '4.18.2', compression: '1.7.4' } },
            'node_modules/express': { version: '4.18.2', dependencies: { 'mid-pkg': '1.0.0' } },
            'node_modules/compression': { version: '1.7.4', dependencies: { 'leaf-pkg': '1.0.0' } },
            'node_modules/mid-pkg': { version: '1.0.0', dependencies: { 'leaf-pkg': '1.0.0' } },
            'node_modules/leaf-pkg': { version: '1.0.0' },
          },
        })
      );

      const multiProvider: VulnerabilityProvider = {
        name: 'mock',
        async lookupBatch() {
          return {
            status: 'success',
            diagnostics: [],
            unverifiedPackages: [],
            advisoriesByPackage: new Map([
              [
                'npm:leaf-pkg@1.0.0',
                [
                  {
                    id: 'GHSA-1111',
                    aliases: [],
                    ecosystem: 'npm',
                    packageName: 'leaf-pkg',
                    summary: 'Adv 1',
                    severity: { normalizedSeverity: 'high' },
                    affectedRanges: [],
                    affectedVersions: ['1.0.0'],
                    fixedVersions: ['1.0.1'],
                    references: [],
                  },
                  {
                    id: 'GHSA-2222',
                    aliases: [],
                    ecosystem: 'npm',
                    packageName: 'leaf-pkg',
                    summary: 'Adv 2',
                    severity: { normalizedSeverity: 'medium' },
                    affectedRanges: [],
                    affectedVersions: ['1.0.0'],
                    fixedVersions: ['1.0.2'],
                    references: [],
                  },
                ],
              ],
            ]),
          };
        },
      };

      const depOut = await new DependencyScanner({}, multiProvider).scan({
        projectRoot: depDir,
        fileDiagnostics: [],
        config: {
          scanners: ['dependencies'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      const v1 = depOut.findings.find((f) => f.metadata?.advisoryId === 'GHSA-1111');
      const v2 = depOut.findings.find((f) => f.metadata?.advisoryId === 'GHSA-2222');
      expect(v1).toBeDefined();
      expect(v2).toBeDefined();
      expect(v1?.metadata?.groupKey).not.toBe(v2?.metadata?.groupKey);
      expect(v1?.evidence).toContain('express@4.18.2 -> mid-pkg@1.0.0 -> leaf-pkg@1.0.0');
      expect(v1?.evidence).toContain('compression@1.7.4 -> leaf-pkg@1.0.0');
      expect(v1?.evidence).not.toContain('express@4.18.2 -> compression@1.7.4');
    } finally {
      fs.rmSync(depDir, { recursive: true, force: true });
    }

    // 4. Magic-byte PNG in .dat file > 1 MB skipped without FILE_TOO_LARGE, oversized .txt still warned
    const binDir = makeTempDir('st-m10-magic-');
    try {
      const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      fs.writeFileSync(path.join(binDir, 'misnamed.dat'), Buffer.concat([pngHeader, Buffer.alloc(1024 * 1024 + 64, 0x41)]));
      fs.writeFileSync(path.join(binDir, 'huge.txt'), 'hello '.repeat(220_000));
      const walk = await walkFilesSafe(binDir, { maxFileSizeBytes: 1024 * 1024 });
      const largeDiags = walk.diagnostics.filter((d) => d.code === 'FILE_TOO_LARGE').map((d) => d.file);
      expect(largeDiags).toEqual(['huge.txt']);
    } finally {
      fs.rmSync(binDir, { recursive: true, force: true });
    }

    // 5. Secret context preserves both gitignored_env and test_fixture + ANSI-safe truncation
    const secDir = makeTempDir('st-m10-ctx-');
    try {
      execFileSync('git', ['init'], { cwd: secDir, stdio: 'ignore' });
      fs.writeFileSync(path.join(secDir, '.gitignore'), 'tests/.env.local\n');
      fs.mkdirSync(path.join(secDir, 'tests'), { recursive: true });
      const synthAws = 'AKIA' + '9KMP2XQ8VL4NR7WZ';
      fs.writeFileSync(path.join(secDir, 'tests', '.env.local'), `AWS_ACCESS_KEY_ID=${synthAws}\n`);
      const out = await new SecretScanner().scan({
        projectRoot: secDir,
        fileDiagnostics: [],
        config: {
          scanners: ['secrets'],
          excludeDirs: ['.git'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      expect(out.findings[0]?.metadata?.gitStatus).toBe('ignored');
      expect(out.findings[0]?.metadata?.contextClassification).toBe('gitignored_test_env');
      expect(out.findings[0]?.metadata?.contextDimensions).toEqual(['gitignored_env', 'test_fixture']);
    } finally {
      fs.rmSync(secDir, { recursive: true, force: true });
    }

    const ansiColored = chalk.dim('packages/backend/src/deeply/nested/config.ts');
    const ansiTruncated = truncatePathLeft(ansiColored, 24);
    expect(ansiTruncated).toContain('config.ts');
    expect(ansiTruncated.replace(/\x1b\[[0-9;]*m/g, '').length).toBeLessThanOrEqual(24);

    // 6. Nested Git repos + non-Git fallback + ScanEngine timeout/skipped/partial + --fail-on-incomplete CLI
    const nestedDir = makeTempDir('st-m10-nestedgit-');
    try {
      fs.mkdirSync(path.join(nestedDir, 'subrepo'), { recursive: true });
      execFileSync('git', ['init'], { cwd: path.join(nestedDir, 'subrepo'), stdio: 'ignore' });
      fs.writeFileSync(path.join(nestedDir, 'subrepo', '.gitignore'), '.env\n');
      fs.writeFileSync(path.join(nestedDir, 'subrepo', '.env'), 'X=1\n');
      const gitCtx = await inspectGitContext(nestedDir, ['subrepo/.env', 'plain.txt']);
      expect(gitCtx.getStatus('subrepo/.env')).toBe('ignored');
      expect(gitCtx.getStatus('plain.txt')).toBe('unknown');

      const reg = new ScannerRegistry();
      reg.register({
        id: 'secrets',
        name: 'Slow',
        version: '1.0.0',
        supportedExtensions: ['.ts'],
        async scan() {
          await new Promise((r) => setTimeout(r, 100));
          return { findings: [], diagnostics: [] };
        },
      });
      const eng = new ScanEngine(reg);
      const rep = await eng.run({
        root: nestedDir,
        scanners: ['secrets', 'sast'],
        configOverrides: { scannerTimeoutMs: 10 },
      });
      expect(rep.overallStatus).toBe('failed');
      const secRes = rep.scanners.find((r) => r.scannerId === 'secrets');
      expect(secRes?.status).toBe('timedOut');
      expect(secRes?.error).toContain('timed out');
      expect(rep.scanners.find((r) => r.scannerId === 'sast')?.status).toBe('skipped');
    } finally {
      fs.rmSync(nestedDir, { recursive: true, force: true });
    }

    // CLI invalid scanner exits 2; --fail-on-incomplete exits 1 on partial coverage
    const cliDir = makeTempDir('st-m10-cliinc-');
    try {
      fs.writeFileSync(
        path.join(cliDir, '.securetrailrc.json'),
        JSON.stringify({ maxFiles: 1 })
      );
      fs.writeFileSync(path.join(cliDir, 'clean1.ts'), 'export const x = 1;\n');
      fs.writeFileSync(path.join(cliDir, 'clean2.ts'), 'export const y = 2;\n');
      const cliJs = path.resolve(__dirname, '../../dist/cli.js');
      const invalidRes = spawnSync(process.execPath, [cliJs, 'scan', '.', '--scanner', 'secrets,unknown_scanner', '--offline'], {
        cwd: cliDir,
        encoding: 'utf8',
      });
      expect(invalidRes.status).toBe(2);
      const strictRes = spawnSync(
        process.execPath,
        [cliJs, 'scan', '.', '--scanner', 'secrets', '--offline', '--fail-on-incomplete'],
        { cwd: cliDir, encoding: 'utf8' }
      );
      expect(strictRes.status).toBe(1);
    } finally {
      fs.rmSync(cliDir, { recursive: true, force: true });
    }
  }, 15_000);

  test('LOW-1 Remediation: Root .env.example does not leak into monorepo child scopes', async () => {
    const dir = makeTempDir('st-m10-low1-');
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'mono-root', private: true, workspaces: ['packages/*'] })
      );
      fs.writeFileSync(path.join(dir, '.env'), 'ROOT_SHARED=1\n');
      fs.writeFileSync(path.join(dir, '.env.example'), 'ROOT_SHARED=\nROOT_EXAMPLE_ONLY=1\n');

      const pkgA = path.join(dir, 'packages', 'a');
      fs.mkdirSync(path.join(pkgA, 'src'), { recursive: true });
      fs.writeFileSync(path.join(pkgA, 'package.json'), JSON.stringify({ name: 'pkg-a' }));
      fs.writeFileSync(path.join(pkgA, '.env'), 'CHILD_A=1\n');
      fs.writeFileSync(
        path.join(pkgA, 'src', 'index.ts'),
        'export const a = process.env.CHILD_A;\nexport const r = process.env.ROOT_SHARED;\nexport const s = process.env.CHILD_B;\n'
      );

      const pkgB = path.join(dir, 'packages', 'b');
      fs.mkdirSync(path.join(pkgB, 'src'), { recursive: true });
      fs.writeFileSync(path.join(pkgB, 'package.json'), JSON.stringify({ name: 'pkg-b' }));
      fs.writeFileSync(path.join(pkgB, '.env'), 'CHILD_B=1\n');
      fs.writeFileSync(path.join(pkgB, '.env.example'), 'CHILD_B=\n');
      fs.writeFileSync(
        path.join(pkgB, 'src', 'index.ts'),
        'export const b = process.env.CHILD_B;\nexport const m = process.env.MISSING_B_KEY;\n'
      );

      const envOut = await new EnvironmentScanner().scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: {
          scanners: ['environment'],
          excludeDirs: ['node_modules', '.git'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });

      // Child scopes must NOT emit ENV-020 for root .env.example keys
      const childEnv020 = envOut.findings.filter(
        (f) => f.ruleId === 'ENV-020' && f.location.file.replace(/\\/g, '/').includes('packages/')
      );
      expect(childEnv020).toHaveLength(0);

      // pkg-a inherits ROOT_SHARED from root .env (no ENV-022 for ROOT_SHARED in pkg-a)
      const pkgARootMissing = envOut.findings.filter(
        (f) =>
          f.ruleId === 'ENV-022' &&
          f.location.file.replace(/\\/g, '/').includes('packages/a') &&
          f.evidence?.includes('ROOT_SHARED')
      );
      expect(pkgARootMissing).toHaveLength(0);

      // Sibling isolation: pkg-a using CHILD_B still flags ENV-022 in pkg-a
      const pkgASiblingMissing = envOut.findings.filter(
        (f) =>
          f.ruleId === 'ENV-022' &&
          f.location.file.replace(/\\/g, '/').includes('packages/a') &&
          f.evidence?.includes('CHILD_B')
      );
      expect(pkgASiblingMissing.length).toBeGreaterThanOrEqual(1);

      // pkg-b has its own .env.example and detects genuine ENV-019 for MISSING_B_KEY
      const pkgBEnv019 = envOut.findings.filter(
        (f) =>
          f.ruleId === 'ENV-019' &&
          f.location.file.replace(/\\/g, '/').includes('packages/b') &&
          f.evidence?.includes('MISSING_B_KEY')
      );
      expect(pkgBEnv019.length).toBeGreaterThanOrEqual(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('LOW-2 Remediation: DEP-005 & DEP-006 aggregate paths, preserve distinct advisories/versions, and stay deterministic', async () => {
    const dir = makeTempDir('st-m10-low2-');
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({
          name: 'low2-app',
          version: '1.0.0',
          dependencies: {
            'parent-b': '1.0.0',
            'parent-a': '1.0.0',
            'parent-c': '1.0.0',
          },
        })
      );
      fs.writeFileSync(
        path.join(dir, 'package-lock.json'),
        JSON.stringify({
          name: 'low2-app',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'low2-app',
              version: '1.0.0',
              dependencies: {
                'parent-b': '1.0.0',
                'parent-a': '1.0.0',
                'parent-c': '1.0.0',
              },
            },
            'node_modules/parent-b': { version: '1.0.0', dependencies: { 'vuln-lib': '1.0.0' } },
            'node_modules/parent-a': { version: '1.0.0', dependencies: { 'vuln-lib': '1.0.0' } },
            'node_modules/parent-c': { version: '1.0.0', dependencies: { 'vuln-lib': '2.0.0' } },
            'node_modules/parent-b/node_modules/vuln-lib': { version: '1.0.0' },
            'node_modules/parent-a/node_modules/vuln-lib': { version: '1.0.0' },
            'node_modules/parent-c/node_modules/vuln-lib': { version: '2.0.0' },
            'node_modules/orphan-vuln': { version: '1.0.0' },
          },
        })
      );

      const mockProvider: VulnerabilityProvider = {
        name: 'mock-low2',
        async lookupBatch() {
          return {
            status: 'success',
            diagnostics: [],
            unverifiedPackages: [],
            advisoriesByPackage: new Map([
              [
                'npm:vuln-lib@1.0.0',
                [
                  {
                    id: 'GHSA-2222-2222-2222',
                    aliases: ['CVE-2024-2222'],
                    ecosystem: 'npm',
                    packageName: 'vuln-lib',
                    summary: 'Advisory Two',
                    severity: { normalizedSeverity: 'high' },
                    affectedRanges: [],
                    affectedVersions: ['1.0.0'],
                    fixedVersions: ['3.0.0'],
                    references: [],
                  },
                  {
                    id: 'GHSA-1111-1111-1111',
                    aliases: ['CVE-2024-1111'],
                    ecosystem: 'npm',
                    packageName: 'vuln-lib',
                    summary: 'Advisory One',
                    severity: { normalizedSeverity: 'critical' },
                    affectedRanges: [],
                    affectedVersions: ['1.0.0'],
                    fixedVersions: ['3.0.0'],
                    references: [],
                  },
                ],
              ],
              [
                'npm:vuln-lib@2.0.0',
                [
                  {
                    id: 'GHSA-1111-1111-1111',
                    aliases: ['CVE-2024-1111'],
                    ecosystem: 'npm',
                    packageName: 'vuln-lib',
                    summary: 'Advisory One',
                    severity: { normalizedSeverity: 'critical' },
                    affectedRanges: [],
                    affectedVersions: ['2.0.0'],
                    fixedVersions: ['3.0.0'],
                    references: [],
                  },
                ],
              ],
              [
                'npm:orphan-vuln@1.0.0',
                [
                  {
                    id: 'GHSA-3333-3333-3333',
                    aliases: ['CVE-2024-3333'],
                    ecosystem: 'npm',
                    packageName: 'orphan-vuln',
                    summary: 'Orphan Advisory',
                    severity: { normalizedSeverity: 'medium' },
                    affectedRanges: [],
                    affectedVersions: ['1.0.0'],
                    fixedVersions: ['2.0.0'],
                    references: [],
                  },
                ],
              ],
            ]),
          };
        },
      };

      const scanCfg = {
        scanners: ['dependencies' as const],
        excludeDirs: ['node_modules'],
        followSymlinks: false,
        maxFileSizeBytes: 1024 * 1024,
        maxFiles: 1000,
        concurrency: 2,
        scannerTimeoutMs: 10000,
        allowlist: [],
      };

      const run1 = await new DependencyScanner({}, mockProvider).scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: scanCfg,
      });
      const run2 = await new DependencyScanner({}, mockProvider).scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: scanCfg,
      });

      // Primary, DEP-005, and DEP-006 for vuln-lib@1.0.0 GHSA-1111 all aggregate both parents deterministically
      const v1G1Primary = run1.findings.find(
        (f) => f.ruleId === 'DEP-001' && f.metadata?.groupKey === 'GHSA-1111-1111-1111::vuln-lib@1.0.0'
      );
      const v1G1Dep005 = run1.findings.find(
        (f) => f.ruleId === 'DEP-005' && f.metadata?.groupKey === 'GHSA-1111-1111-1111::vuln-lib@1.0.0'
      );
      const v1G1Dep006 = run1.findings.find(
        (f) => f.ruleId === 'DEP-006' && f.metadata?.groupKey === 'GHSA-1111-1111-1111::vuln-lib@1.0.0'
      );
      expect(v1G1Primary).toBeDefined();
      expect(v1G1Dep005).toBeDefined();
      expect(v1G1Dep006).toBeDefined();
      for (const f of [v1G1Primary, v1G1Dep005, v1G1Dep006]) {
        expect(f?.metadata?.introducedBy).toContain('parent-a');
        expect(f?.metadata?.introducedBy).toContain('parent-b');
        expect(f?.metadata?.dependencyPaths).toContainEqual(['parent-a@1.0.0', 'vuln-lib@1.0.0']);
        expect(f?.metadata?.dependencyPaths).toContainEqual(['parent-b@1.0.0', 'vuln-lib@1.0.0']);
      }
      expect(v1G1Dep005?.metadata?.introducedBy).toEqual(v1G1Primary?.metadata?.introducedBy);
      expect(v1G1Dep006?.metadata?.introducedBy).toEqual(v1G1Primary?.metadata?.introducedBy);
      expect(v1G1Dep005?.metadata?.dependencyPaths).toEqual(v1G1Primary?.metadata?.dependencyPaths);
      expect(v1G1Dep006?.metadata?.dependencyPaths).toEqual(v1G1Primary?.metadata?.dependencyPaths);

      // Distinct advisories on same package version remain separate
      expect(
        run1.findings.find(
          (f) => f.ruleId === 'DEP-005' && f.metadata?.groupKey === 'GHSA-2222-2222-2222::vuln-lib@1.0.0'
        )
      ).toBeDefined();

      // Different vulnerable versions remain separate
      expect(
        run1.findings.find(
          (f) => f.ruleId === 'DEP-005' && f.metadata?.groupKey === 'GHSA-1111-1111-1111::vuln-lib@2.0.0'
        )
      ).toBeDefined();

      // Incomplete graph (orphan-vuln@1.0.0 with no introducedBy) falls back cleanly
      const orphanPrimary = run1.findings.find(
        (f) => f.metadata?.groupKey === 'GHSA-3333-3333-3333::orphan-vuln@1.0.0'
      );
      expect(orphanPrimary).toBeDefined();
      expect(orphanPrimary?.metadata?.dependencyPaths).toEqual([['orphan-vuln@1.0.0']]);

      // Deterministic ordering
      const sig = (fsList: typeof run1.findings) =>
        fsList.map((f) => `${f.ruleId}:${String(f.metadata?.groupKey ?? '')}`);
      expect(sig(run1.findings)).toEqual(sig(run2.findings));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('Edge Cases: git ENOENT, .git worktree file, dependency graph cycle, Unicode truncation', async () => {
    // 1. Mocked git ENOENT
    const enoentDir = makeTempDir('st-m10-enoent-');
    try {
      fs.mkdirSync(path.join(enoentDir, '.git'));
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const cp = require('child_process');
      const spy = jest.spyOn(cp, 'execFile').mockImplementation((...args: unknown[]) => {
        const cb = args[args.length - 1] as (err: NodeJS.ErrnoException, stdout: string, stderr: string) => void;
        const err: NodeJS.ErrnoException = new Error('spawn git ENOENT');
        err.code = 'ENOENT';
        cb(err, '', '');
        return { stdin: null } as unknown;
      });
      try {
        const ctx = await inspectGitContext(enoentDir, ['.env']);
        expect(ctx.gitAvailable).toBe(false);
      } finally {
        spy.mockRestore();
      }
    } finally {
      fs.rmSync(enoentDir, { recursive: true, force: true });
    }

    // 2. .git file fixture (worktree / submodule)
    const wtDir = makeTempDir('st-m10-wt-');
    try {
      fs.writeFileSync(path.join(wtDir, '.git'), 'gitdir: ../.git/worktrees/wt\n');
      const wtCtx = await inspectGitContext(wtDir, ['src/index.ts']);
      expect(wtCtx).toBeDefined();
      expect(typeof wtCtx.getStatus('src/index.ts')).toBe('string');
    } finally {
      fs.rmSync(wtDir, { recursive: true, force: true });
    }

    // 3. Dependency graph cycle handling
    const cycDir = makeTempDir('st-m10-cyc-');
    try {
      fs.writeFileSync(
        path.join(cycDir, 'package.json'),
        JSON.stringify({ name: 'cyc-app', version: '1.0.0', dependencies: { 'cyc-a': '1.0.0' } })
      );
      fs.writeFileSync(
        path.join(cycDir, 'package-lock.json'),
        JSON.stringify({
          name: 'cyc-app',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'cyc-app', version: '1.0.0', dependencies: { 'cyc-a': '1.0.0' } },
            'node_modules/cyc-a': { version: '1.0.0', dependencies: { 'cyc-b': '1.0.0' } },
            'node_modules/cyc-b': { version: '1.0.0', dependencies: { 'cyc-a': '1.0.0' } },
          },
        })
      );
      const cycOut = await new DependencyScanner({ offline: true }).scan({
        projectRoot: cycDir,
        fileDiagnostics: [],
        config: {
          scanners: ['dependencies'],
          excludeDirs: ['node_modules'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 5000,
          allowlist: [],
        },
      });
      expect(cycOut.findings).toBeDefined();
    } finally {
      fs.rmSync(cycDir, { recursive: true, force: true });
    }

    // 4. Unicode (emoji + CJK) path truncation without surrogate corruption
    const uTrunc = truncatePathLeft('src/🔒安全/長いファイル名/deep/config.ts', 22);
    expect(uTrunc.length).toBeLessThanOrEqual(22);
    expect(() => encodeURIComponent(uTrunc)).not.toThrow();
  }, 15_000);
});
