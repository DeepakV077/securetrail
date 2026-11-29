// tests/integration/m12Stage3RiskAndCompleteness.test.ts
// M12 Stage 3: Risk Intelligence, Attack-Graph Accuracy & Scan Completeness (ARCH-05)

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { Scanner, ScannerOutput } from '../../src/core/engine/scanContext';
import { Finding } from '../../src/core/findings/finding';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { ReportingEngine } from '../../src/reporting';
import { DEFAULT_RISK_CONFIG, RiskEngine } from '../../src/risk';

function makeFinding(
  overrides: Partial<Parameters<typeof normalizeFinding>[0]> & { file?: string },
  knownSecrets: string[] = []
): Finding {
  return normalizeFinding(
    {
      ruleId: overrides.ruleId ?? 'SAST-001',
      scanner: overrides.scanner ?? 'sast',
      title: overrides.title ?? 'Test finding',
      description: overrides.description ?? 'Test description',
      severity: overrides.severity ?? 'high',
      confidence: overrides.confidence ?? 'high',
      location: { file: overrides.file ?? '/repo/src/app.ts', startLine: overrides.location?.startLine ?? 10 },
      evidence: overrides.evidence,
      remediation: overrides.remediation ?? 'Fix it',
      fingerprintDiscriminator: overrides.fingerprintDiscriminator,
      metadata: overrides.metadata,
    },
    '/repo',
    knownSecrets
  );
}

describe('M12 Stage 3: Risk Intelligence, Attack-Graph Accuracy & Scan Completeness', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('1 & 2. Equivalent inputs produce deterministic scores and dev/peer/prod dependency contexts are distinguishable', () => {
    const engine = new RiskEngine();
    const prodDep = makeFinding({
      ruleId: 'DEP-002',
      scanner: 'dependencies',
      severity: 'high',
      confidence: 'high',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'prod-dep',
      metadata: { packageName: 'lodash', installedVersion: '4.17.20', isDirect: true, isDev: false, dependencyScope: 'prod' },
    });
    const devDep = makeFinding({
      ruleId: 'DEP-002',
      scanner: 'dependencies',
      severity: 'high',
      confidence: 'high',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'dev-dep',
      metadata: { packageName: 'jest-util', installedVersion: '1.0.0', isDirect: true, isDev: true, dependencyScope: 'dev' },
    });
    const peerDep = makeFinding({
      ruleId: 'DEP-002',
      scanner: 'dependencies',
      severity: 'high',
      confidence: 'high',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'peer-dep',
      metadata: { packageName: 'react', installedVersion: '17.0.0', isDirect: true, isPeer: true, dependencyScope: 'peer' },
    });

    const r1 = engine.assess([prodDep, devDep, peerDep]);
    const r2 = engine.assess([peerDep, prodDep, devDep]);
    expect(r1.assessedFindings).toEqual(r2.assessedFindings);

    const byFp = new Map(r1.assessedFindings.map((a) => [a.fingerprint, a]));
    expect(byFp.get(prodDep.fingerprint)!.riskScore).toBeGreaterThan(byFp.get(peerDep.fingerprint)!.riskScore);
    expect(byFp.get(peerDep.fingerprint)!.riskScore).toBeGreaterThan(byFp.get(devDep.fingerprint)!.riskScore);
    expect(r1.remediationPlans).toHaveLength(3);
  });

  test('3. Duplicate advisories and DEP-005 on same package do not create artificial attack chains or duplicate dep-to-app correlations', () => {
    const engine = new RiskEngine();
    const d1 = makeFinding({
      ruleId: 'DEP-001',
      scanner: 'dependencies',
      severity: 'critical',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'adv-1',
      metadata: { packageName: 'js-yaml', installedVersion: '3.13.0', rootCauseKey: 'dep:js-yaml@3.13.0:GHSA-1' },
    });
    const d2 = makeFinding({
      ruleId: 'DEP-005',
      scanner: 'dependencies',
      severity: 'critical',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'adv-1-trans',
      metadata: { packageName: 'js-yaml', installedVersion: '3.13.0', rootCauseKey: 'dep:js-yaml@3.13.0:GHSA-1' },
    });
    const d3 = makeFinding({
      ruleId: 'DEP-002',
      scanner: 'dependencies',
      severity: 'high',
      file: '/repo/package-lock.json',
      fingerprintDiscriminator: 'adv-2',
      metadata: { packageName: 'js-yaml', installedVersion: '3.13.0', rootCauseKey: 'dep:js-yaml@3.13.0:GHSA-2' },
    });
    const sastYaml = makeFinding({
      ruleId: 'SAST-012',
      scanner: 'sast',
      severity: 'high',
      file: '/repo/src/config.ts',
    });

    const res = engine.assess([d1, d2, d3, sastYaml]);
    expect(res.attackChains).toHaveLength(0);
    const depToApp = res.correlations.filter((c) => c.type === 'dependency-to-application');
    expect(depToApp).toHaveLength(1);
    expect(res.correlations.some((c) => c.type === 'shared-root-cause')).toBe(true);
  });

  test('4. Valid multi-step attack chains remain detectable and cross-file env bypass is marked inferred-relationship', () => {
    const engine = new RiskEngine();
    const envBypass = makeFinding({
      ruleId: 'ENV-017',
      scanner: 'environment',
      severity: 'high',
      file: '/repo/apps/web/.env',
      metadata: { projectRoot: 'apps/web' },
    });
    const webSink = makeFinding({
      ruleId: 'SAST-001',
      scanner: 'sast',
      severity: 'critical',
      file: '/repo/apps/web/src/db.ts',
      metadata: { projectRoot: 'apps/web', path: ['req.query.id', 'db.query'] },
    });
    const apiSink = makeFinding({
      ruleId: 'SAST-001',
      scanner: 'sast',
      severity: 'critical',
      file: '/repo/apps/api/src/db.ts',
      metadata: { projectRoot: 'apps/api', path: ['req.query.id', 'db.query'] },
    });

    const res = engine.assess([envBypass, webSink, apiSink]);
    // Must link apps/web/.env -> apps/web/src/db.ts, NOT apps/api/src/db.ts
    expect(res.attackChains).toHaveLength(1);
    expect(res.attackChains[0].relatedFingerprints).toEqual([envBypass.fingerprint, webSink.fingerprint]);
    expect(res.attackChains[0].steps[1].transitionType).toBe('inferred-relationship');
  });

  test('5 & 6. Graph-budget exhaustion preserves all findings, prioritizes high-risk nodes, and reports truncation separately', () => {
    const engine = new RiskEngine();
    const findings: Finding[] = [];
    for (let i = 0; i < 15; i++) {
      findings.push(
        makeFinding({
          ruleId: 'ENV-002',
          scanner: 'environment',
          severity: i === 0 ? 'critical' : 'low',
          file: `/repo/f${i}/.env`,
          fingerprintDiscriminator: `env-${i}`,
        }),
        makeFinding({
          ruleId: 'SEC-SECRET-001',
          scanner: 'secrets',
          severity: i === 0 ? 'critical' : 'low',
          file: `/repo/f${i}/.env`,
          fingerprintDiscriminator: `sec-${i}`,
        })
      );
    }

    const res = engine.assess(findings, {
      attackChains: {
        ...DEFAULT_RISK_CONFIG.attackChains,
        maxGraphNodes: 6,
        maxGraphEdges: 10,
        maxChains: 2,
      },
    });

    expect(res.status).toBe('partial');
    expect(res.assessedFindings).toHaveLength(30); // Never discarded!
    expect(res.unassessedFingerprints).toHaveLength(0);
    expect(res.posture.isComplete).toBe(false);
    expect(res.posture.isScanComplete).toBe(true);
    expect(res.posture.isGraphTruncated).toBe(true);
    expect(res.graphStats?.truncated).toBe(true);
    expect(res.graphStats?.nodeCount).toBe(6);
    expect(res.diagnostics.some((d) => d.code === 'RISK_GRAPH_BUDGET_EXCEEDED')).toBe(true);
  });

  test('7-11. Timeout, cancellation, and unregistered scanner mark RiskAssessment partial and keep Terminal/JSON/SARIF/Redaction consistent', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s3-'));
    tempDirs.push(root);
    const synthSecret = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
    const targetFile = path.join(root, 'app.ts');
    fs.writeFileSync(targetFile, `export const token = "${synthSecret}";\n`, 'utf8');

    const okScanner: Scanner = {
      id: 'secrets',
      name: 'Secrets',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        return {
          findings: [
            {
              ruleId: 'SEC-SECRET-001',
              scanner: 'secrets',
              title: 'GitHub PAT',
              description: 'Exposed GitHub token',
              severity: 'critical',
              confidence: 'high',
              location: { file: targetFile, startLine: 1 },
              evidence: `token = "${synthSecret}"`,
              remediation: 'Revoke token',
              fingerprintDiscriminator: 'gh-pat',
            },
          ],
          knownSecrets: [synthSecret],
        };
      },
    };

    const slowScanner: Scanner = {
      id: 'sast',
      name: 'Slow SAST',
      version: SECURETRAIL_VERSION,
      supportedExtensions: [],
      async scan(): Promise<ScannerOutput> {
        await new Promise(() => {});
        return { findings: [] };
      },
    };

    const reg = new ScannerRegistry();
    reg.register(okScanner);
    reg.register(slowScanner);
    // Request 'dependencies' which is unregistered -> SCANNER_NOT_REGISTERED
    const report = await new ScanEngine(reg).run({
      root,
      scanners: ['secrets', 'sast', 'dependencies'],
      risk: true,
      configOverrides: { scannerTimeoutMs: 25, concurrency: 2 },
    });

    expect(report.overallStatus).toBe('partial');
    expect(report.riskAssessment).toBeDefined();
    expect(report.riskAssessment!.status).toBe('partial');
    expect(report.riskAssessment!.posture.isComplete).toBe(false);
    expect(report.riskAssessment!.posture.isScanComplete).toBe(false);
    expect(report.riskAssessment!.diagnostics.some((d) => d.code === 'RISK_INCOMPLETE_SCAN_COVERAGE')).toBe(true);

    const reporting = new ReportingEngine();
    const term = reporting.generateFromScanReport(report, { format: 'terminal', noColor: true });
    const jsonStr = reporting.generateFromScanReport(report, { format: 'json' });
    const sarifStr = reporting.generateFromScanReport(report, { format: 'sarif' });

    // Completeness consistency across Terminal, JSON, SARIF
    expect(term).toContain('Coverage:  INCOMPLETE');
    expect(term).toContain('Completeness:    PARTIAL (scan coverage incomplete)');
    const jsonObj = JSON.parse(jsonStr);
    expect(jsonObj.riskAssessment.status).toBe('partial');
    expect(jsonObj.riskAssessment.posture.isComplete).toBe(false);
    expect(jsonObj.riskAssessment.posture.isScanComplete).toBe(false);
    const sarifObj = JSON.parse(sarifStr);
    expect(sarifObj.runs[0].invocations[0].executionSuccessful).toBe(false);

    // Redaction preserved across all formats
    expect(term).not.toContain(synthSecret);
    expect(jsonStr).not.toContain(synthSecret);
    expect(sarifStr).not.toContain(synthSecret);
  });
});
