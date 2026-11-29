// src/reporting/normalizers/reportNormalizer.ts
// Normalizes ScanReport (+ optional M6 RiskAssessmentResult) into an immutable,
// deterministically ordered NormalizedReport without mutating source objects.

import { ScanReport } from '../../core/engine/scanContext';
import { Finding, ScannerCategory, SEVERITY_ORDER, Severity } from '../../core/findings/finding';
import {
  NormalizedDiagnostic,
  NormalizedFinding,
  NormalizedReport,
  NormalizedRiskAssessment,
  NormalizedScannerStatus,
  ReportSummary,
} from '../types';
import { normalizeReportPath } from '../utils/pathNormalizer';
import { sanitizeMetadataRecord, sanitizeReportText } from '../utils/redactionGuard';

export const REPORT_FORMAT_SCHEMA_VERSION = '1.0.0' as const;

function compareNormalizedFindings(a: NormalizedFinding, b: NormalizedFinding): number {
  const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
  if (sevDiff !== 0) return sevDiff;

  const fileDiff = a.location.file.localeCompare(b.location.file);
  if (fileDiff !== 0) return fileDiff;

  const lineDiff = a.location.startLine - b.location.startLine;
  if (lineDiff !== 0) return lineDiff;

  const ruleDiff = a.ruleId.localeCompare(b.ruleId);
  if (ruleDiff !== 0) return ruleDiff;

  return a.fingerprint.localeCompare(b.fingerprint);
}

function normalizeSingleFinding(finding: Finding, projectRoot: string): NormalizedFinding {
  const safeFile = normalizeReportPath(projectRoot, finding.location?.file ?? '.');
  const startLine =
    typeof finding.location?.startLine === 'number' && finding.location.startLine >= 1
      ? Math.trunc(finding.location.startLine)
      : 1;

  return {
    id: finding.id,
    ruleId: finding.ruleId,
    scanner: finding.scanner,
    title: sanitizeReportText(finding.title, 300),
    description: sanitizeReportText(finding.description, 1000),
    severity: finding.severity,
    confidence: finding.confidence,
    location: {
      file: safeFile,
      startLine,
      endLine:
        typeof finding.location?.endLine === 'number'
          ? Math.max(startLine, Math.trunc(finding.location.endLine))
          : null,
      startColumn:
        typeof finding.location?.startColumn === 'number' && finding.location.startColumn >= 0
          ? Math.trunc(finding.location.startColumn)
          : null,
      endColumn:
        typeof finding.location?.endColumn === 'number' && finding.location.endColumn >= 0
          ? Math.trunc(finding.location.endColumn)
          : null,
    },
    redactedEvidence: finding.redactedEvidence
      ? sanitizeReportText(finding.redactedEvidence, 240)
      : null,
    remediation: sanitizeReportText(finding.remediation, 1000),
    references: finding.references ? [...finding.references] : [],
    fingerprint: finding.fingerprint,
    suppressed: Boolean(finding.suppression?.suppressed),
    suppressionReason: finding.suppression?.reason
      ? sanitizeReportText(finding.suppression.reason, 300)
      : null,
    metadata: sanitizeMetadataRecord(finding.metadata),
  };
}

export function normalizeScanReport(scanReport: ScanReport): NormalizedReport {
  const projectRoot = scanReport.projectRoot || '.';

  const findings = scanReport.findings
    .map((f) => normalizeSingleFinding(f, projectRoot))
    .sort(compareNormalizedFindings);

  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const byScanner: Record<ScannerCategory, number> = {
    secrets: 0,
    environment: 0,
    dependencies: 0,
    sast: 0,
  };

  for (const f of findings) {
    bySeverity[f.severity]++;
    byScanner[f.scanner]++;
  }

  const summary: ReportSummary = {
    totalFindings: findings.length,
    bySeverity,
    byScanner,
  };

  const scanners: NormalizedScannerStatus[] = [...scanReport.scanners]
    .sort((a, b) => a.scannerId.localeCompare(b.scannerId))
    .map((s) => ({
      scannerId: s.scannerId,
      scannerName: s.scannerName,
      scannerVersion: s.scannerVersion,
      status: s.status,
      durationMs: s.durationMs,
      findingsCount: s.findingsCount,
      ...(s.coverage ? { coverage: { ...s.coverage } } : {}),
      error: s.error ? sanitizeReportText(s.error, 500) : null,
    }));

  const diagnostics: NormalizedDiagnostic[] = [];
  for (const s of scanReport.scanners) {
    for (const d of s.diagnostics) {
      diagnostics.push({
        source: 'scanner',
        level: d.level,
        code: d.code ?? 'SCANNER_DIAGNOSTIC',
        message: sanitizeReportText(d.message, 500),
        file: d.file ? normalizeReportPath(projectRoot, d.file) : null,
      });
    }
  }
  for (const fd of scanReport.fileDiagnostics) {
    diagnostics.push({
      source: 'filesystem',
      level:
        fd.code === 'PERMISSION_DENIED' || fd.code === 'READ_ERROR'
          ? 'error'
          : fd.code === 'GENERATED_FILE_SKIPPED'
            ? 'info'
            : 'warning',
      code: fd.code,
      message: sanitizeReportText(fd.message, 500),
      file: normalizeReportPath(projectRoot, fd.file),
    });
  }

  let riskAssessment: NormalizedRiskAssessment | null = null;
  if (scanReport.riskAssessment) {
    const ra = scanReport.riskAssessment;
    for (const rd of ra.diagnostics) {
      diagnostics.push({
        source: 'risk',
        level: rd.level,
        code: rd.code,
        message: sanitizeReportText(rd.message, 500),
        file: null,
      });
    }

    riskAssessment = {
      status: ra.status,
      posture: { ...ra.posture },
      assessedFindings: [...ra.assessedFindings],
      unassessedFingerprints: [...ra.unassessedFingerprints],
      correlations: [...ra.correlations],
      attackChains: [...ra.attackChains],
      remediationPlans: [...ra.remediationPlans],
      durationMs: ra.durationMs,
      error: ra.error ? sanitizeReportText(ra.error, 500) : null,
    };
  }

  diagnostics.sort(
    (a, b) =>
      a.source.localeCompare(b.source) ||
      a.code.localeCompare(b.code) ||
      (a.file ?? '').localeCompare(b.file ?? '') ||
      a.message.localeCompare(b.message)
  );

  const aggregateScannerMs = scanners.reduce((acc, s) => acc + s.durationMs, 0);
  const totalDurationMs = scanReport.totalDurationMs ?? aggregateScannerMs;

  return {
    schemaVersion: REPORT_FORMAT_SCHEMA_VERSION,
    tool: {
      name: 'SecureTrail',
      version: scanReport.secureTrailVersion,
    },
    scan: {
      target: normalizeReportPath(projectRoot, projectRoot) === '.' ? '.' : projectRoot,
      status: scanReport.overallStatus,
      hasFailures: scanReport.hasFailures,
      timestamp: scanReport.timestamp,
      durationMs: totalDurationMs,
      aggregateScannerMs,
      ...(scanReport.coverage ? { coverage: scanReport.coverage } : {}),
      scanners,
    },
    summary,
    findings,
    riskAssessment,
    diagnostics,
  };
}
