// tests/integration/m11ReliabilityRemediation.test.ts
// Regression tests for M11 Stage 2 (DEF-01 through DEF-07).

import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { ENGINE_VERSION, ScanEngine } from '../../src/core/engine/scanEngine';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { buildAttackChains } from '../../src/risk/attackChains/chainBuilder';
import { correlateFindings } from '../../src/risk/correlation/correlator';
import { RiskEngine } from '../../src/risk/riskEngine';
import { isVersionAffectedByAdvisory } from '../../src/scanners/dependencies/analyzers/versionRangeAnalyzer';
import { DependencyScanner } from '../../src/scanners/dependencies/scanner';
import { VulnerabilityProvider } from '../../src/scanners/dependencies/providers/vulnerabilityProvider';
import { NormalizedAdvisory } from '../../src/scanners/dependencies/utils/advisoryNormalizer';
import { EnvironmentScanner } from '../../src/scanners/environment/scanner';
import { SastScanner } from '../../src/scanners/sast/scanner';
import { SecretScanner } from '../../src/scanners/secrets/scanner';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('M11 Stage 2 — Production Reliability Remediation', () => {
  test('DEF-01: Never recommends downgrade from unrelated major branch (mongoose@9.7.2)', async () => {
    const multiRangeWithSameMajorFix: NormalizedAdvisory = {
      id: 'GHSA-mongoose-multi-1',
      aliases: [],
      summary: 'Multi-branch advisory',
      ecosystem: 'npm',
      packageName: 'mongoose',
      affectedRanges: [
        { type: 'SEMVER', events: [{ introduced: '6.0.0' }, { fixed: '6.13.11' }] },
        { type: 'SEMVER', events: [{ introduced: '7.0.0' }, { fixed: '7.8.4' }] },
        { type: 'SEMVER', events: [{ introduced: '9.0.0' }, { fixed: '9.8.0' }] },
      ],
      affectedVersions: [],
      fixedVersions: ['6.13.11', '7.8.4', '9.8.0'],
      references: [],
      severity: { normalizedSeverity: 'high' },
    };

    const res1 = isVersionAffectedByAdvisory('npm', '9.7.2', multiRangeWithSameMajorFix);
    expect(res1.affected).toBe(true);
    expect(res1.fixedVersions).toEqual(['9.8.0']);
    expect(res1.fixedVersions).not.toContain('6.13.11');

    const multiRangeNoFixIn9x: NormalizedAdvisory = {
      id: 'GHSA-mongoose-nofix-9x',
      aliases: [],
      summary: '9.x unpatched yet',
      ecosystem: 'npm',
      packageName: 'mongoose',
      affectedRanges: [
        { type: 'SEMVER', events: [{ introduced: '6.0.0' }, { fixed: '6.13.11' }] },
        { type: 'SEMVER', events: [{ introduced: '9.0.0' }] },
      ],
      affectedVersions: [],
      fixedVersions: ['6.13.11'],
      references: [],
      severity: { normalizedSeverity: 'critical' },
    };

    const res2 = isVersionAffectedByAdvisory('npm', '9.7.2', multiRangeNoFixIn9x);
    expect(res2.affected).toBe(true);
    expect(res2.fixedVersions).toEqual([]);

    const dir = makeTempDir('st-m11-def01-');
    try {
      fs.writeFileSync(
        path.join(dir, 'package.json'),
        JSON.stringify({ name: 'm11-def01', version: '1.0.0', dependencies: { mongoose: '9.7.2' } })
      );
      fs.writeFileSync(
        path.join(dir, 'package-lock.json'),
        JSON.stringify({
          name: 'm11-def01',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'm11-def01', version: '1.0.0', dependencies: { mongoose: '9.7.2' } },
            'node_modules/mongoose': { version: '9.7.2' },
          },
        })
      );

      const provider: VulnerabilityProvider = {
        name: 'mock-osv',
        async lookupBatch() {
          return {
            status: 'success',
            diagnostics: [],
            unverifiedPackages: [],
            advisoriesByPackage: new Map([
              ['npm:mongoose@9.7.2', [multiRangeWithSameMajorFix, multiRangeNoFixIn9x]],
            ]),
          };
        },
      };

      const out = await new DependencyScanner({}, provider).scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: loadScanConfig(dir, { overrides: { scanners: ['dependencies'] } }),
      });

      const adv1 = out.findings.find((f) => f.metadata?.advisoryId === 'GHSA-mongoose-multi-1' && f.ruleId === 'DEP-002');
      expect(adv1?.metadata?.fixedVersions).toEqual(['9.8.0']);
      expect(adv1?.remediation).toContain('9.8.0');
      expect(adv1?.remediation).not.toContain('6.13.11');

      const adv2 = out.findings.find((f) => f.metadata?.advisoryId === 'GHSA-mongoose-nofix-9x' && f.ruleId === 'DEP-001');
      expect(adv2?.metadata?.remediationType).toBe('no_fix_available');
      expect(adv2?.remediation).toContain('No verified patched version available yet');
      expect(
        out.findings.find((f) => f.ruleId === 'DEP-006' && f.metadata?.advisoryId === 'GHSA-mongoose-nofix-9x')
      ).toBeUndefined();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('DEF-02: Single authoritative version across package.json, CLI, engine, JSON, and SARIF', () => {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../package.json'), 'utf-8')) as { version: string };
    expect(SECURETRAIL_VERSION).toBe(pkg.version);
    expect(ENGINE_VERSION).toBe(pkg.version);

    const cliJs = path.resolve(__dirname, '../../dist/cli.js');
    const verRes = spawnSync(process.execPath, [cliJs, '--version'], { encoding: 'utf8' });
    expect(verRes.status).toBe(0);
    expect(verRes.stdout.trim()).toBe(pkg.version);

    const dir = makeTempDir('st-m11-def02-');
    try {
      fs.writeFileSync(path.join(dir, 'index.ts'), 'export const ok = 1;\n');
      const jsonRes = spawnSync(process.execPath, [cliJs, 'scan', '.', '--scanner', 'secrets', '--offline', '--format', 'json'], {
        cwd: dir,
        encoding: 'utf8',
      });
      expect(jsonRes.status).toBe(0);
      const jsonObj = JSON.parse(jsonRes.stdout) as { tool: { version: string } };
      expect(jsonObj.tool.version).toBe(pkg.version);

      const sarifRes = spawnSync(process.execPath, [cliJs, 'scan', '.', '--scanner', 'secrets', '--offline', '--format', 'sarif'], {
        cwd: dir,
        encoding: 'utf8',
      });
      expect(sarifRes.status).toBe(0);
      const sarifObj = JSON.parse(sarifRes.stdout) as { runs: Array<{ tool: { driver: { version: string } } }> };
      expect(sarifObj.runs[0].tool.driver.version).toBe(pkg.version);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('DEF-03 & DEF-05: Monorepo Git context, .gitignore inheritance, tracked/untracked/ignored .env & ENV-004 accuracy', async () => {
    const dir = makeTempDir('st-m11-def03-');
    try {
      execFileSync('git', ['init'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir, stdio: 'ignore' });

      const dummyUri = 'mongodb+srv://app_svc:xK9pQ2mR8vL4nW7z@cluster0.internal.net/shopdb';
      const dummyToken = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';

      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'mono', workspaces: ['server', 'tracked-pkg', 'untracked-pkg'] }));
      fs.writeFileSync(path.join(dir, '.gitignore'), '.env\n');

      // 1. server/.env ignored by root .gitignore
      const serverDir = path.join(dir, 'server');
      fs.mkdirSync(serverDir, { recursive: true });
      fs.writeFileSync(path.join(serverDir, 'package.json'), JSON.stringify({ name: 'server' }));
      fs.writeFileSync(path.join(serverDir, '.env'), `MONGODB_URI=${dummyUri}\n`);

      // 2. nested .gitignore in client/.gitignore
      const clientDir = path.join(dir, 'client');
      fs.mkdirSync(clientDir, { recursive: true });
      fs.writeFileSync(path.join(clientDir, 'package.json'), JSON.stringify({ name: 'client' }));
      fs.writeFileSync(path.join(clientDir, '.gitignore'), '.env.local\n');
      fs.writeFileSync(path.join(clientDir, '.env.local'), 'PORT=3000\n');

      // 3. tracked .env despite .gitignore
      const trackedDir = path.join(dir, 'tracked-pkg');
      fs.mkdirSync(trackedDir, { recursive: true });
      fs.writeFileSync(path.join(trackedDir, 'package.json'), JSON.stringify({ name: 'tracked-pkg' }));
      fs.writeFileSync(path.join(trackedDir, '.env'), `GITHUB_TOKEN=${dummyToken}\n`);
      execFileSync('git', ['add', '-f', 'tracked-pkg/.env'], { cwd: dir, stdio: 'ignore' });

      // 4. untracked .env.custom NOT covered by .gitignore
      const untrackedDir = path.join(dir, 'untracked-pkg');
      fs.mkdirSync(untrackedDir, { recursive: true });
      fs.writeFileSync(path.join(untrackedDir, 'package.json'), JSON.stringify({ name: 'untracked-pkg' }));
      fs.writeFileSync(path.join(untrackedDir, '.env.custom'), `GITHUB_TOKEN=${dummyToken}\n`);

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({
        root: dir,
        scanners: ['environment', 'secrets'],
        risk: true,
      });

      const norm = (f: string) => f.replace(/\\/g, '/');

      // server/.env covered by root .gitignore -> NO ENV-001, NO ENV-002
      expect(report.findings.filter((f) => f.ruleId === 'ENV-001' && norm(f.location.file).includes('server/.env'))).toHaveLength(0);
      expect(report.findings.filter((f) => f.ruleId === 'ENV-002' && norm(f.location.file).includes('server/.env'))).toHaveLength(0);

      // client/.env.local covered by nested .gitignore -> NO ENV-001
      expect(report.findings.filter((f) => f.ruleId === 'ENV-001' && norm(f.location.file).includes('client/.env.local'))).toHaveLength(0);

      // server/.env ENV-004 downgraded to info/localOnly; SecretScanner still detects it
      const serverEnv004 = report.findings.find((f) => f.ruleId === 'ENV-004' && norm(f.location.file).includes('server/.env'));
      expect(serverEnv004?.severity).toBe('info');
      expect(serverEnv004?.metadata?.isLocalOnly).toBe(true);
      expect(report.findings.some((f) => f.scanner === 'secrets' && norm(f.location.file).includes('server/.env'))).toBe(true);

      // server/.env must NOT trigger credential-exposure correlation
      const serverCredCorr = report.riskAssessment?.correlations.filter((c) =>
        c.type === 'credential-exposure' && c.explanation.includes('server/.env')
      );
      expect(serverCredCorr).toHaveLength(0);

      // tracked-pkg/.env -> ENV-002 fires, ENV-004 remains high, credential-exposure correlation fires
      expect(report.findings.some((f) => f.ruleId === 'ENV-002' && norm(f.location.file).includes('tracked-pkg/.env'))).toBe(true);
      const trackedEnv004 = report.findings.find((f) => f.ruleId === 'ENV-004' && norm(f.location.file).includes('tracked-pkg/.env'));
      expect(trackedEnv004?.severity).toBe('high');
      expect(
        report.riskAssessment?.correlations.some((c) => c.type === 'credential-exposure' && c.explanation.includes('tracked-pkg/.env'))
      ).toBe(true);

      // untracked-pkg/.env.custom -> ENV-001 fires, ENV-002 does not
      expect(report.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).includes('untracked-pkg/.env.custom'))).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'ENV-002' && norm(f.location.file).includes('untracked-pkg/.env.custom'))).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('DEF-04 & DEF-07: No self-referential DEP-005 chains/correlations, informative budget diagnostic, and dev vs prod risk scoring', () => {
    const prodPrimary = normalizeFinding(
      {
        ruleId: 'DEP-001',
        scanner: 'dependencies',
        title: 'GHSA-1: foo@1.0.0',
        description: 'Crit',
        severity: 'critical',
        confidence: 'high',
        location: { file: 'package-lock.json', startLine: 1 },
        remediation: 'Upgrade foo',
        fingerprintDiscriminator: 'vuln:foo:1.0.0:GHSA-1',
        metadata: {
          packageName: 'foo',
          installedVersion: '1.0.0',
          advisoryId: 'GHSA-1',
          isDirect: true,
          isDev: false,
          rootCauseKey: 'dep:foo@1.0.0:GHSA-1',
        },
      },
      '.'
    );
    const prodTrans = normalizeFinding(
      {
        ruleId: 'DEP-005',
        scanner: 'dependencies',
        title: 'Transitive foo@1.0.0',
        description: 'Trans',
        severity: 'critical',
        confidence: 'high',
        location: { file: 'package-lock.json', startLine: 1 },
        remediation: 'Upgrade parent',
        fingerprintDiscriminator: 'transitive:foo:1.0.0:GHSA-1',
        metadata: {
          packageName: 'foo',
          installedVersion: '1.0.0',
          advisoryId: 'GHSA-1',
          isDirect: false,
          isDev: false,
          rootCauseKey: 'dep:foo@1.0.0:GHSA-1',
        },
      },
      '.'
    );
    const devPrimary = normalizeFinding(
      {
        ruleId: 'DEP-001',
        scanner: 'dependencies',
        title: 'GHSA-2: bar@1.0.0',
        description: 'Crit dev',
        severity: 'critical',
        confidence: 'high',
        location: { file: 'package-lock.json', startLine: 1 },
        remediation: 'Upgrade bar',
        fingerprintDiscriminator: 'vuln:bar:1.0.0:GHSA-2',
        metadata: {
          packageName: 'bar',
          installedVersion: '1.0.0',
          advisoryId: 'GHSA-2',
          isDirect: true,
          isDev: true,
          rootCauseKey: 'dep:bar@1.0.0:GHSA-2',
        },
      },
      '.'
    );

    const risk = new RiskEngine().assess([prodPrimary, prodTrans, devPrimary]);
    expect(risk.attackChains).toHaveLength(0);
    expect(risk.correlations.filter((c) => c.type === 'shared-root-cause')).toHaveLength(0);

    const prodAssessed = risk.assessedFindings.find((a) => a.fingerprint === prodPrimary.fingerprint)!;
    const devAssessed = risk.assessedFindings.find((a) => a.fingerprint === devPrimary.fingerprint)!;
    expect(prodAssessed.riskScore).toBeGreaterThan(devAssessed.riskScore);
    expect(devAssessed.riskScore).toBeGreaterThan(0);
    expect(JSON.stringify(devAssessed.evidence)).toContain('Development-only dependency');

    // Verify informative budget diagnostic when maxGraphNodes is exceeded
    const budgetRes = new RiskEngine().assess([prodPrimary, devPrimary], {
      attackChains: { maxGraphNodes: 1, maxGraphEdges: 10, maxChains: 10, maxGraphDepth: 4, enabled: true },
    });
    const budgetDiag = budgetRes.diagnostics.find((d) => d.code === 'RISK_GRAPH_BUDGET_EXCEEDED');
    expect(budgetDiag?.message).toContain('maxNodes=1');

    // Keep unused imports referenced
    expect(typeof buildAttackChains).toBe('function');
    expect(typeof correlateFindings).toBe('function');
  });

  test('DEF-06: SAST configuration semantics align with effective scanner selection', async () => {
    const dir = makeTempDir('st-m11-def06-');
    try {
      const defCfg = loadScanConfig(dir);
      expect(defCfg.scanners).not.toContain('sast');
      expect(defCfg.sast?.enabled).toBe(false);

      const enabledCfg = loadScanConfig(dir, { overrides: { scanners: ['secrets', 'sast'] } });
      expect(enabledCfg.scanners).toContain('sast');
      expect(enabledCfg.sast?.enabled).toBe(true);

      const disabledExplicit = loadScanConfig(dir, {
        overrides: { scanners: ['sast'], sast: { enabled: false } },
      });
      expect(disabledExplicit.sast?.enabled).toBe(false);
      const sastOut = await new SastScanner().scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: disabledExplicit,
      });
      expect(sastOut.diagnostics?.some((d) => d.code === 'SAST_SCANNER_DISABLED')).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test('ADV-01 & ENV-004: Git ignore negation (!.env.local), non-Git/unavailable fallback, and context-specific ENV-004 remediation', async () => {
    const dummyToken = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const gitDir = makeTempDir('st-m11-adv01-git-');
    try {
      execFileSync('git', ['init'], { cwd: gitDir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: gitDir, stdio: 'ignore' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: gitDir, stdio: 'ignore' });

      // .env* followed by !.env.local negation
      fs.writeFileSync(path.join(gitDir, '.gitignore'), '.env*\n!.env.local\n!.env.example\n');
      fs.writeFileSync(path.join(gitDir, '.env.local'), `GITHUB_TOKEN=${dummyToken}\n`);
      fs.writeFileSync(path.join(gitDir, '.env.production'), `GITHUB_TOKEN=${dummyToken}\n`);
      fs.writeFileSync(path.join(gitDir, '.env.tracked'), `GITHUB_TOKEN=${dummyToken}\n`);
      execFileSync('git', ['add', '-f', '.env.tracked'], { cwd: gitDir, stdio: 'ignore' });

      const nestedDir = path.join(gitDir, 'apps', 'web');
      fs.mkdirSync(nestedDir, { recursive: true });
      fs.writeFileSync(path.join(nestedDir, 'package.json'), JSON.stringify({ name: 'web' }));
      fs.writeFileSync(path.join(nestedDir, '.gitignore'), '.env.staging\n');
      fs.writeFileSync(path.join(nestedDir, '.env.staging'), 'PORT=4000\n');
      fs.writeFileSync(path.join(gitDir, 'package.json'), JSON.stringify({ name: 'root', workspaces: ['apps/*'] }));

      const envOut = await new EnvironmentScanner().scan({
        projectRoot: gitDir,
        fileDiagnostics: [],
        config: loadScanConfig(gitDir, { overrides: { scanners: ['environment'] } }),
      });

      const norm = (f: string) => f.replace(/\\/g, '/');
      // 1 & 2: untracked .env.local matching negation !.env.local MUST trigger ENV-001
      expect(envOut.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).endsWith('/.env.local'))).toBe(true);
      // 3: genuinely ignored .env.production MUST NOT trigger ENV-001
      expect(envOut.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).endsWith('/.env.production'))).toBe(false);
      // 4: tracked .env.tracked despite ignore rules MUST trigger ENV-002
      expect(envOut.findings.some((f) => f.ruleId === 'ENV-002' && norm(f.location.file).endsWith('/.env.tracked'))).toBe(true);
      // 5: nested .gitignore .env.staging MUST NOT trigger ENV-001
      expect(envOut.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).endsWith('/.env.staging'))).toBe(false);

      // ENV-004 context-specific remediation
      const env004LocalNeg = envOut.findings.find((f) => f.ruleId === 'ENV-004' && norm(f.location.file).endsWith('/.env.local'));
      const env004Ignored = envOut.findings.find((f) => f.ruleId === 'ENV-004' && norm(f.location.file).endsWith('/.env.production'));
      const env004Tracked = envOut.findings.find((f) => f.ruleId === 'ENV-004' && norm(f.location.file).endsWith('/.env.tracked'));
      expect(env004LocalNeg?.remediation).toContain('covered by .gitignore before committing');
      expect(env004Ignored?.remediation).toContain('currently Git-ignored');
      expect(env004Tracked?.remediation).toContain('git rm --cached');
    } finally {
      fs.rmSync(gitDir, { recursive: true, force: true });
    }

    // 6. Non-Git directory falls back to .gitignore lines
    const nonGitDir = makeTempDir('st-m11-adv01-nongit-');
    try {
      fs.writeFileSync(path.join(nonGitDir, '.gitignore'), '.env\n');
      fs.writeFileSync(path.join(nonGitDir, '.env'), 'PORT=3000\n');
      fs.writeFileSync(path.join(nonGitDir, '.env.unlisted'), 'PORT=3001\n');
      const nonGitOut = await new EnvironmentScanner().scan({
        projectRoot: nonGitDir,
        fileDiagnostics: [],
        config: loadScanConfig(nonGitDir, { overrides: { scanners: ['environment'] } }),
      });
      const norm = (f: string) => f.replace(/\\/g, '/');
      expect(nonGitOut.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).endsWith('/.env'))).toBe(false);
      expect(nonGitOut.findings.some((f) => f.ruleId === 'ENV-001' && norm(f.location.file).endsWith('/.env.unlisted'))).toBe(true);
    } finally {
      fs.rmSync(nonGitDir, { recursive: true, force: true });
    }

    // 7. Git unavailable (ENOENT) falls back safely to .gitignore lines
    const enoentDir = makeTempDir('st-m11-adv01-enoent-');
    try {
      fs.mkdirSync(path.join(enoentDir, '.git'));
      fs.writeFileSync(path.join(enoentDir, '.gitignore'), '.env\n');
      fs.writeFileSync(path.join(enoentDir, '.env'), 'PORT=3000\n');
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
        const out = await new EnvironmentScanner().scan({
          projectRoot: enoentDir,
          fileDiagnostics: [],
          config: loadScanConfig(enoentDir, { overrides: { scanners: ['environment'] } }),
        });
        expect(out.findings.some((f) => f.ruleId === 'ENV-001')).toBe(false);
        expect(out.diagnostics?.some((d) => d.code === 'GIT_CONTEXT_UNAVAILABLE')).toBe(true);
      } finally {
        spy.mockRestore();
      }
    } finally {
      fs.rmSync(enoentDir, { recursive: true, force: true });
    }
  }, 15_000);

  test('ADV-02: Stable upgrade preference over prerelease, prerelease-only fallback, and cross-major ordering', () => {
    const stableAndRc: NormalizedAdvisory = {
      id: 'GHSA-adv02-1',
      aliases: [],
      summary: 'RC + stable',
      ecosystem: 'npm',
      packageName: 'pkg',
      affectedRanges: [
        { type: 'SEMVER', events: [{ introduced: '9.0.0' }, { fixed: '9.8.0-rc.1' }, { fixed: '9.8.0' }] },
      ],
      affectedVersions: [],
      fixedVersions: ['9.8.0-rc.1', '9.8.0'],
      references: [],
    };
    const resStable = isVersionAffectedByAdvisory('npm', '9.7.2', stableAndRc);
    expect(resStable.affected).toBe(true);
    expect(resStable.fixedVersions).toEqual(['9.8.0', '9.8.0-rc.1']);

    const rcOnly: NormalizedAdvisory = {
      id: 'GHSA-adv02-2',
      aliases: [],
      summary: 'RC only',
      ecosystem: 'npm',
      packageName: 'pkg',
      affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '9.0.0' }, { fixed: '9.8.0-rc.1' }] }],
      affectedVersions: [],
      fixedVersions: ['9.8.0-rc.1'],
      references: [],
    };
    const resRcOnly = isVersionAffectedByAdvisory('npm', '9.7.2', rcOnly);
    expect(resRcOnly.affected).toBe(true);
    expect(resRcOnly.fixedVersions).toEqual(['9.8.0-rc.1']);

    // Prerelease installed version upgrades to next valid version
    const resFromPre = isVersionAffectedByAdvisory('npm', '9.7.2-beta.1', stableAndRc);
    expect(resFromPre.affected).toBe(true);
    expect(resFromPre.fixedVersions[0]).toBe('9.8.0-rc.1');

    // Cross-major fallback when same-major has no fix, and stable preferred over prerelease across majors
    const crossMajor: NormalizedAdvisory = {
      id: 'GHSA-adv02-3',
      aliases: [],
      summary: 'Cross-major',
      ecosystem: 'npm',
      packageName: 'pkg',
      affectedRanges: [
        { type: 'SEMVER', events: [{ introduced: '8.0.0' }, { fixed: '10.0.0-alpha.1' }, { fixed: '10.0.0' }] },
      ],
      affectedVersions: [],
      fixedVersions: ['10.0.0-alpha.1', '10.0.0'],
      references: [],
    };
    const resCross = isVersionAffectedByAdvisory('npm', '9.0.0', crossMajor);
    expect(resCross.affected).toBe(true);
    expect(resCross.fixedVersions).toEqual(['10.0.0', '10.0.0-alpha.1']);
  });
});
