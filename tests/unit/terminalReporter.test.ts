// tests/unit/terminalReporter.test.ts
import { ScanReport } from '../../src/core/engine/scanContext';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import { formatTerminalReport } from '../../src/reporting/reporters/terminal/terminalReporter';
import { RiskEngine } from '../../src/risk';

function makeReport(findingsCount = 0, withRisk = false, partial = false): ScanReport {
  const severities = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const scanners = ['secrets', 'environment', 'dependencies', 'sast'] as const;

  const findings = Array.from({ length: findingsCount }, (_, i) =>
    normalizeFinding(
      {
        ruleId: i === 0 ? 'SEC-SECRET-001' : `SAST-00${(i % 5) + 1}`,
        scanner: scanners[i % scanners.length],
        title: `Issue ${i} \x1b[31mINJECTED\x1b[0m`,
        description: `Description ${i}`,
        severity: severities[i % severities.length],
        confidence: 'high',
        location: { file: `/repo/src/file${i}.ts`, startLine: i + 1 },
        evidence: i === 0 ? 'token=ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d' : `line ${i}`,
        remediation: `Fix issue ${i}`,
        fingerprintDiscriminator: `term-${i}`,
      },
      '/repo',
      ['ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d']
    )
  );

  const riskAssessment = withRisk ? new RiskEngine().assess(findings) : undefined;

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
        durationMs: 42,
        findingsCount: findings.filter((f) => f.scanner === 'secrets').length,
        diagnostics: partial ? [{ level: 'warning', code: 'GIT_SHALLOW', message: 'Shallow git repo' }] : [],
      },
    ],
    findings,
    fileDiagnostics: partial ? [{ file: '/repo/bad.ts', code: 'FILE_TOO_LARGE', message: 'Too large' }] : [],
    riskAssessment,
  };
}

describe('M7 Stage 3: Terminal Reporter', () => {
  test('renders empty report cleanly with risk disabled', () => {
    const norm = normalizeScanReport(makeReport(0, false, false));
    const out = formatTerminalReport(norm, { noColor: true });

    expect(out).toContain('SECURETRAIL');
    expect(out).toContain('Risk Mode: DISABLED');
    expect(out).toContain('No security findings detected.');
    expect(out).not.toContain('RISK INTELLIGENCE');
  });

  test('renders all severity levels, scanners, risk intelligence, P0-P4, posture, and diagnostics', () => {
    const norm = normalizeScanReport(makeReport(5, true, true));
    const snapshot = JSON.stringify(norm);
    const out = formatTerminalReport(norm, { noColor: true });

    expect(JSON.stringify(norm)).toBe(snapshot); // Immutability
    expect(out).toContain('Status:    PARTIAL');
    expect(out).toContain('Risk Mode: ENABLED');
    expect(out).toContain('CRITICAL');
    expect(out).toContain('HIGH');
    expect(out).toContain('MEDIUM');
    expect(out).toContain('LOW');
    expect(out).toContain('INFO');
    expect(out).toContain('RISK INTELLIGENCE');
    expect(out).toContain('P0=');
    expect(out).toContain('REMEDIATION PRIORITIES');
    expect(out).toContain('DIAGNOSTICS (2)');
    expect(out).toContain('FILE_TOO_LARGE');
    // No ANSI escape sequences and no raw secret leaked
    expect(out).not.toContain('\x1b');
    expect(out).not.toContain('ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d');
  });

  test('handles large finding collections with explicit truncation notice and deterministic output', () => {
    const norm = normalizeScanReport(makeReport(40, false, false));
    const out1 = formatTerminalReport(norm, { noColor: true, verbose: false });
    const out2 = formatTerminalReport(norm, { noColor: true, verbose: false });

    expect(out1).toBe(out2); // Deterministic
    expect(out1).toContain('15 more finding(s) hidden');

    const verboseOut = formatTerminalReport(norm, { noColor: true, verbose: true });
    expect(verboseOut).not.toContain('more finding(s) hidden');
    expect(verboseOut).toContain('Fix:');
  });

  test('respects NO_COLOR environment variable', () => {
    const prev = process.env.NO_COLOR;
    process.env.NO_COLOR = '1';
    try {
      const norm = normalizeScanReport(makeReport(1, false, false));
      const out = formatTerminalReport(norm);
      expect(out).not.toContain('\x1b');
    } finally {
      if (prev === undefined) delete process.env.NO_COLOR;
      else process.env.NO_COLOR = prev;
    }
  });
});
