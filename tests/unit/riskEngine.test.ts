// tests/unit/riskEngine.test.ts
import { Finding } from '../../src/core/findings/finding';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { DEFAULT_RISK_CONFIG, RiskEngine } from '../../src/risk';

function makeFinding(overrides: Partial<Parameters<typeof normalizeFinding>[0]> & { file?: string }): Finding {
  return normalizeFinding(
    {
      ruleId: overrides.ruleId ?? 'SAST-001',
      scanner: overrides.scanner ?? 'sast',
      title: overrides.title ?? 'Test finding',
      description: overrides.description ?? 'Test description',
      severity: overrides.severity ?? 'high',
      confidence: overrides.confidence ?? 'high',
      location: { file: overrides.file ?? '/repo/src/app.ts', startLine: overrides.location?.startLine ?? 10 },
      remediation: overrides.remediation ?? 'Fix it',
      fingerprintDiscriminator: overrides.fingerprintDiscriminator,
      metadata: overrides.metadata,
    },
    '/repo'
  );
}

describe('RiskEngine Unit & Security Regression Tests (M6)', () => {
  const engine = new RiskEngine();

  test('computes deterministic 5-dimension scores and preserves original Finding immutability', () => {
    const f = makeFinding({
      ruleId: 'SAST-001',
      scanner: 'sast',
      severity: 'critical',
      confidence: 'high',
      file: '/repo/src/auth/login.ts',
      metadata: { source: 'req.query.id', sink: 'db.query', path: ['source:req.query.id', 'db.query'] },
    });
    const originalCopy = JSON.stringify(f);

    const res1 = engine.assess([f]);
    const res2 = engine.assess([f]);

    expect(JSON.stringify(f)).toBe(originalCopy); // Never mutated
    expect(res1.assessedFindings).toHaveLength(1);
    const a = res1.assessedFindings[0];
    expect(a.riskScore).toBe(93); // (40 + 22 + 17 + 7 + 7) * 1.0 = 93
    expect(a.riskLevel).toBe('critical');
    expect(a.priority).toBe('P0');
    expect(res1.assessedFindings).toEqual(res2.assessedFindings); // Deterministic
  });

  test('low-confidence critical finding is downgraded by 0.65x multiplier and is not P0', () => {
    const f = makeFinding({
      ruleId: 'SEC-SECRET-001',
      scanner: 'secrets',
      severity: 'critical',
      confidence: 'low',
      file: '/repo/src/utils/helper.ts',
    });

    const res = engine.assess([f]);
    const a = res.assessedFindings[0];
    expect(a.originalSeverity).toBe('critical');
    expect(a.riskScore).toBeLessThan(70);
    expect(a.priority).not.toBe('P0');
  });

  test('correlates credential-exposure and rejects unrelated same-file findings', () => {
    const envTracked = makeFinding({
      ruleId: 'ENV-002',
      scanner: 'environment',
      severity: 'critical',
      confidence: 'high',
      file: '/repo/.env',
    });
    const secret = makeFinding({
      ruleId: 'SEC-SECRET-001',
      scanner: 'secrets',
      severity: 'critical',
      confidence: 'high',
      file: '/repo/.env',
    });

    const res = engine.assess([envTracked, secret]);
    expect(res.correlations.some((c) => c.type === 'credential-exposure')).toBe(true);
    expect(res.attackChains.length).toBeGreaterThanOrEqual(1);
    expect(res.remediationPlans).toHaveLength(1); // Grouped by credential-file:.env

    // Two unrelated low/medium findings in a general file should NOT correlate or form a chain
    const u1 = makeFinding({ ruleId: 'SAST-014', scanner: 'sast', severity: 'medium', file: '/repo/src/ui.ts', location: { file: '/repo/src/ui.ts', startLine: 5 } });
    const u2 = makeFinding({ ruleId: 'SAST-016', scanner: 'sast', severity: 'medium', file: '/repo/src/ui.ts', location: { file: '/repo/src/ui.ts', startLine: 20 } });
    const unrelatedRes = engine.assess([u1, u2]);
    expect(unrelatedRes.correlations).toHaveLength(0);
    expect(unrelatedRes.attackChains).toHaveLength(0);
  });

  test('enforces maxFindingsAnalyzed overflow deterministically with partial status', () => {
    const findings: Finding[] = [];
    for (let i = 0; i < 10; i++) {
      findings.push(
        makeFinding({
          ruleId: 'SAST-001',
          severity: i < 3 ? 'critical' : 'low',
          file: `/repo/src/f${i}.ts`,
          fingerprintDiscriminator: `item-${i}`,
        })
      );
    }

    const res = engine.assess(findings, {
      analysis: { ...DEFAULT_RISK_CONFIG.analysis, maxFindingsAnalyzed: 2 },
    });

    expect(res.status).toBe('partial');
    expect(res.assessedFindings).toHaveLength(2);
    expect(res.unassessedFingerprints).toHaveLength(8);
    expect(res.posture.unassessedCriticalCount).toBe(1);
    expect(res.posture.isComplete).toBe(false);
    expect(res.diagnostics.some((d) => d.code === 'RISK_FINDING_LIMIT_EXCEEDED')).toBe(true);
  });
});
