// tests/unit/sarifReporter.test.ts
import { ScanReport } from '../../src/core/engine/scanContext';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import {
  formatSarifReport,
  validateSarif210Structure,
} from '../../src/reporting/reporters/sarif/sarifReporter';
import { RiskEngine } from '../../src/risk';

function makeSarifTestReport(count = 0, withRisk = false): ScanReport {
  const specs = [
    { ruleId: 'SEC-SECRET-001', scanner: 'secrets' as const, severity: 'critical' as const, file: '/repo/.env', col: 0 },
    { ruleId: 'ENV-013', scanner: 'environment' as const, severity: 'high' as const, file: '/repo/.env.prod', col: 2 },
    { ruleId: 'DEP-003', scanner: 'dependencies' as const, severity: 'medium' as const, file: '/repo/package-lock.json', col: undefined },
    { ruleId: 'SAST-014', scanner: 'sast' as const, severity: 'low' as const, file: '/repo/src/unicode café.ts', col: 4 },
    { ruleId: 'ENV-020', scanner: 'environment' as const, severity: 'info' as const, file: '/repo/.env.example', col: undefined },
    { ruleId: 'SEC-SECRET-001', scanner: 'secrets' as const, severity: 'critical' as const, file: '/repo/src/dupRule.ts', col: 1 },
  ];

  const findings = Array.from({ length: count }, (_, i) => {
    const sp = specs[i % specs.length];
    return normalizeFinding(
      {
        ruleId: sp.ruleId,
        scanner: sp.scanner,
        title: `Finding ${i} \x1b[31mANSI\x1b[0m`,
        description: `Description ${i}`,
        severity: sp.severity,
        confidence: 'high',
        location: {
          file: sp.file,
          startLine: i + 1,
          ...(sp.col !== undefined ? { startColumn: sp.col } : {}),
        },
        evidence: i === 0 ? 'AKIA9KMP2XQ8VL4NR7WZ' : `safe evidence ${i}`,
        remediation: `Fix ${i}`,
        fingerprintDiscriminator: `sarif-${i}`,
      },
      '/repo',
      ['AKIA9KMP2XQ8VL4NR7WZ']
    );
  });

  return {
    secureTrailVersion: '1.1.0',
    schemaVersion: '1.0.0',
    timestamp: '2026-11-28T00:00:00.000Z',
    projectRoot: '/repo',
    overallStatus: 'success',
    hasFailures: false,
    scanners: [
      {
        scannerId: 'secrets',
        scannerName: 'Secret Detection Scanner',
        scannerVersion: '1.1.0',
        status: 'success',
        durationMs: 10,
        findingsCount: findings.filter((f) => f.scanner === 'secrets').length,
        diagnostics: [],
      },
    ],
    findings,
    fileDiagnostics: [],
    riskAssessment: withRisk ? new RiskEngine().assess(findings) : undefined,
  };
}

describe('M7 Stage 5: SARIF 2.1.0 Reporter', () => {
  test('generates valid SARIF 2.1.0 for empty report', () => {
    const norm = normalizeScanReport(makeSarifTestReport(0, false));
    const sarif = JSON.parse(formatSarifReport(norm));
    expect(validateSarif210Structure(sarif)).toEqual({ valid: true, errors: [] });
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results).toEqual([]);
    expect(sarif.runs[0].tool.driver.rules).toEqual([]);
  });

  test('maps severities, deduplicates rules, encodes Unicode URIs, preserves fingerprints & M6 risk, and redacts secrets', () => {
    const norm = normalizeScanReport(makeSarifTestReport(6, true));
    const before = JSON.stringify(norm);

    const sarifStr1 = formatSarifReport(norm);
    const sarifStr2 = formatSarifReport(norm);

    expect(JSON.stringify(norm)).toBe(before); // Immutability
    expect(sarifStr1).toBe(sarifStr2); // Deterministic
    expect(sarifStr1).not.toContain('AKIA9KMP2XQ8VL4NR7WZ');
    expect(sarifStr1).not.toContain('\x1b');

    const sarif = JSON.parse(sarifStr1);
    expect(validateSarif210Structure(sarif)).toEqual({ valid: true, errors: [] });

    const run = sarif.runs[0];
    // 6 findings across 5 unique ruleIds -> exactly 5 rules (deduplicated)
    expect(run.tool.driver.rules).toHaveLength(5);
    expect(run.results).toHaveLength(6);

    // Check severity mapping & 1-based column
    const critResult = run.results.find((r: { ruleId: string }) => r.ruleId === 'SEC-SECRET-001');
    expect(critResult.level).toBe('error');
    expect(critResult.properties.securetrailSeverity).toBe('critical');
    expect(critResult.properties.riskScore).toBeGreaterThan(0);
    expect(critResult.properties.priority).toBeDefined();
    expect(critResult.partialFingerprints['securetrail/v1']).toMatch(/^[a-f0-9]{64}$/);
    expect(critResult.locations[0].physicalLocation.region.startColumn).toBe(1);

    // Unicode URI encoding
    const unicodeResult = run.results.find((r: { ruleId: string }) => r.ruleId === 'SAST-014');
    expect(unicodeResult.locations[0].physicalLocation.artifactLocation.uri).toBe(
      'src/unicode%20caf%C3%A9.ts'
    );
  });

  test('handles large 1000-finding SARIF report cleanly', () => {
    const norm = normalizeScanReport(makeSarifTestReport(1000, false));
    const sarif = JSON.parse(formatSarifReport(norm));
    expect(validateSarif210Structure(sarif).valid).toBe(true);
    expect(sarif.runs[0].results).toHaveLength(1000);
  });
});
