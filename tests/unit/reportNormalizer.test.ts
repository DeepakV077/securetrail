// tests/unit/reportNormalizer.test.ts
import { ScanReport } from '../../src/core/engine/scanContext';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import { normalizeReportPath, toSarifUri } from '../../src/reporting/utils/pathNormalizer';
import { sanitizeReportText, stripTerminalControlChars } from '../../src/reporting/utils/redactionGuard';
import { RiskEngine } from '../../src/risk';

function makeEmptyScanReport(root = '/repo'): ScanReport {
  return {
    secureTrailVersion: '1.1.0',
    schemaVersion: '1.0.0',
    timestamp: '2026-11-28T00:00:00.000Z',
    projectRoot: root,
    overallStatus: 'success',
    hasFailures: false,
    scanners: [
      {
        scannerId: 'secrets',
        scannerName: 'Secret Detection Scanner',
        scannerVersion: '1.1.0',
        status: 'success',
        durationMs: 12,
        findingsCount: 0,
        diagnostics: [],
      },
    ],
    findings: [],
    fileDiagnostics: [],
  };
}

describe('M7 Stage 2: Report Normalizer, Path Normalizer & Redaction Guard', () => {
  test('normalizes empty scan report with explicit null riskAssessment', () => {
    const scanReport = makeEmptyScanReport();
    const norm = normalizeScanReport(scanReport);

    expect(norm.schemaVersion).toBe('1.0.0');
    expect(norm.tool.name).toBe('SecureTrail');
    expect(norm.summary.totalFindings).toBe(0);
    expect(norm.findings).toEqual([]);
    expect(norm.riskAssessment).toBeNull();
  });

  test('normalizes Windows, POSIX, and external paths safely and generates valid SARIF URIs', () => {
    const winRoot = 'C:\\projects\\app';
    expect(normalizeReportPath(winRoot, 'C:\\projects\\app\\src\\my file.ts')).toBe('src/my file.ts');
    expect(normalizeReportPath('/repo', '/repo/src/index.ts')).toBe('src/index.ts');
    expect(normalizeReportPath('/repo', '/etc/passwd')).toBe('<external>/passwd');
    expect(normalizeReportPath('/repo', '../outside/secret.env')).toBe('<external>/secret.env');
    expect(toSarifUri('src/my file.ts')).toBe('src/my%20file.ts');
  });

  test('strips ANSI control sequences and redacts secrets without destroying ordinary text', () => {
    const malicious = '\x1b[31mFAKE_ERROR\x1b[0m normal text with ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const stripped = stripTerminalControlChars(malicious);
    expect(stripped).not.toContain('\x1b');
    expect(stripped).toContain('FAKE_ERROR normal text');

    const safe = sanitizeReportText(malicious);
    expect(safe).not.toContain('ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d');
    expect(safe).toContain('[REDACTED]');
  });

  test('preserves finding immutability, deterministic ordering, partial diagnostics, and M6 risk data', () => {
    const fLow = normalizeFinding(
      {
        ruleId: 'ENV-020',
        scanner: 'environment',
        title: 'Unused var',
        description: 'Unused',
        severity: 'low',
        confidence: 'medium',
        location: { file: '/repo/z.env', startLine: 5 },
        remediation: 'Remove',
        fingerprintDiscriminator: 'low-1',
      },
      '/repo'
    );
    const fCrit = normalizeFinding(
      {
        ruleId: 'SAST-001',
        scanner: 'sast',
        title: 'SQLi \x1b[31mInjected',
        description: 'SQLi flow',
        severity: 'critical',
        confidence: 'high',
        location: { file: '/repo/a.ts', startLine: 10 },
        remediation: 'Parameterize',
        fingerprintDiscriminator: 'crit-1',
      },
      '/repo'
    );

    const riskAssessment = new RiskEngine().assess([fLow, fCrit]);
    const scanReport: ScanReport = {
      ...makeEmptyScanReport('/repo'),
      overallStatus: 'partial',
      findings: [fLow, fCrit],
      fileDiagnostics: [{ file: '/repo/locked.ts', code: 'PERMISSION_DENIED', message: 'EACCES' }],
      riskAssessment,
    };

    const beforeF = JSON.stringify(fCrit);
    const norm1 = normalizeScanReport(scanReport);
    const norm2 = normalizeScanReport({ ...scanReport, findings: [fCrit, fLow] });

    expect(JSON.stringify(fCrit)).toBe(beforeF); // Immutable
    expect(norm1).toEqual(norm2); // Deterministic regardless of input order
    expect(norm1.findings[0].ruleId).toBe('SAST-001'); // Critical first
    expect(norm1.findings[0].title).not.toContain('\x1b');
    expect(norm1.findings[1].ruleId).toBe('ENV-020');
    expect(norm1.riskAssessment).not.toBeNull();
    expect(norm1.riskAssessment!.posture.totalFindings).toBe(2);
    expect(norm1.diagnostics.some((d) => d.code === 'PERMISSION_DENIED')).toBe(true);
  });
});
