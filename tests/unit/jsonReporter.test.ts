// tests/unit/jsonReporter.test.ts
import * as fs from 'fs';
import * as path from 'path';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';
import { ScanReport } from '../../src/core/engine/scanContext';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import {
  formatJsonReport,
  validateJsonReportStructure,
} from '../../src/reporting/reporters/json/jsonReporter';
import { RiskEngine } from '../../src/risk';

function makeScanReport(count = 0, withRisk = false, partial = false): ScanReport {
  const sevs = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const scanners = ['secrets', 'environment', 'dependencies', 'sast'] as const;

  const findings = Array.from({ length: count }, (_, i) =>
    normalizeFinding(
      {
        ruleId: i === 0 ? 'SEC-SECRET-001' : `SAST-00${(i % 5) + 1}`,
        scanner: scanners[i % scanners.length],
        title: `Finding ${i} — unicode ✓ \x1b[31mANSI\x1b[0m`,
        description: `Desc ${i}`,
        severity: sevs[i % sevs.length],
        confidence: 'high',
        location: { file: `/repo/src/mod${i}.ts`, startLine: i + 1 },
        evidence: i === 0 ? 'AKIA9KMP2XQ8VL4NR7WZ' : `evidence ${i}`,
        remediation: `Remediate ${i}`,
        fingerprintDiscriminator: `json-${i}`,
      },
      '/repo',
      ['AKIA9KMP2XQ8VL4NR7WZ']
    )
  );

  return {
    secureTrailVersion: '1.1.0',
    schemaVersion: '1.0.0',
    timestamp: '2026-11-28T00:00:00.000Z',
    projectRoot: '/repo',
    overallStatus: partial ? 'partial' : 'success',
    hasFailures: false,
    scanners: [
      {
        scannerId: 'secrets',
        scannerName: 'Secret Detection Scanner',
        scannerVersion: '1.1.0',
        status: partial ? 'partial' : 'success',
        durationMs: 15,
        findingsCount: findings.filter((f) => f.scanner === 'secrets').length,
        diagnostics: [],
      },
    ],
    findings,
    fileDiagnostics: partial ? [{ file: '/repo/x.ts', code: 'READ_ERROR', message: 'EACCES' }] : [],
    riskAssessment: withRisk ? new RiskEngine().assess(findings) : undefined,
  };
}

describe('M7 Stage 4: Versioned JSON Reporter & Schema', () => {
  test('schemas/report.schema.json is valid JSON schema', () => {
    const schemaPath = path.resolve(__dirname, '../../schemas/report.schema.json');
    const schema = JSON.parse(fs.readFileSync(schemaPath, 'utf-8'));
    expect(schema.properties.schemaVersion.const).toBe('1.0.0');
    expect(schema.required).toContain('riskAssessment');
    const validate = addFormats(new Ajv({ strict: false })).compile(schema);
    for (const report of [makeScanReport(), makeScanReport(5, true, true)]) {
      const document = JSON.parse(formatJsonReport(normalizeScanReport(report)));
      const valid = validate(document);
      expect({ valid, errors: validate.errors?.map(({ instancePath, keyword }) => ({ instancePath, keyword })) })
        .toEqual({ valid: true, errors: undefined });
    }
  });

  test('serializes empty report with explicit null riskAssessment and passes validation', () => {
    const norm = normalizeScanReport(makeScanReport(0, false, false));
    const jsonStr = formatJsonReport(norm);
    const parsed = JSON.parse(jsonStr);

    expect(validateJsonReportStructure(parsed)).toEqual({ valid: true, errors: [] });
    expect(parsed.schemaVersion).toBe('1.0.0');
    expect(parsed.riskAssessment).toBeNull();
    expect(parsed.summary.totalFindings).toBe(0);
  });

  test('supports pretty/compact modes, deterministic output, immutability, and redaction', () => {
    const norm = normalizeScanReport(makeScanReport(5, true, true));
    const before = JSON.stringify(norm);

    const pretty1 = formatJsonReport(norm, { pretty: true });
    const pretty2 = formatJsonReport(norm, { pretty: true });
    const compact = formatJsonReport(norm, { pretty: false });

    expect(JSON.stringify(norm)).toBe(before); // Immutable
    expect(pretty1).toBe(pretty2); // Deterministic
    expect(compact).not.toContain('\n  ');
    expect(pretty1).not.toContain('AKIA9KMP2XQ8VL4NR7WZ');
    expect(pretty1).not.toContain('\x1b');
    expect(pretty1).toContain('✓'); // Unicode preserved

    const parsed = JSON.parse(pretty1);
    expect(validateJsonReportStructure(parsed).valid).toBe(true);
    expect(parsed.scan.status).toBe('partial');
    expect(parsed.riskAssessment).not.toBeNull();
    expect(parsed.riskAssessment.posture.totalFindings).toBe(5);
  });

  test('handles large 1000-finding report cleanly', () => {
    const norm = normalizeScanReport(makeScanReport(1000, false, false));
    const parsed = JSON.parse(formatJsonReport(norm, { pretty: false }));
    expect(validateJsonReportStructure(parsed).valid).toBe(true);
    expect(parsed.findings).toHaveLength(1000);
  });
});
