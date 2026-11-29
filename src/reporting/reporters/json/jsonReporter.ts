// src/reporting/reporters/json/jsonReporter.ts
// Deterministic, versioned JSON reporter (schemaVersion 1.0.0) consuming NormalizedReport.

import { JsonReportV1, NormalizedReport } from '../../types';
import { sanitizeMetadataRecord, sanitizeReportText } from '../../utils/redactionGuard';

export interface JsonReporterOptions {
  pretty?: boolean;
}

/**
 * Build a clean, deterministic JsonReportV1 object without mutating the input NormalizedReport.
 */
export function buildJsonReportObject(report: NormalizedReport): JsonReportV1 {
  return {
    schemaVersion: report.schemaVersion,
    tool: {
      name: report.tool.name,
      version: sanitizeReportText(report.tool.version, 64),
    },
    scan: {
      target: sanitizeReportText(report.scan.target, 300),
      status: report.scan.status,
      hasFailures: report.scan.hasFailures,
      timestamp: sanitizeReportText(report.scan.timestamp, 64),
      durationMs: report.scan.durationMs,
      ...(report.scan.aggregateScannerMs !== undefined
        ? { aggregateScannerMs: report.scan.aggregateScannerMs }
        : {}),
      ...(report.scan.coverage ? { coverage: { ...report.scan.coverage } } : {}),
      scanners: report.scan.scanners.map((s) => ({
        scannerId: s.scannerId,
        scannerName: sanitizeReportText(s.scannerName, 120),
        scannerVersion: sanitizeReportText(s.scannerVersion, 32),
        status: s.status,
        durationMs: s.durationMs,
        findingsCount: s.findingsCount,
        ...(s.coverage ? { coverage: { ...s.coverage } } : {}),
        error: s.error ? sanitizeReportText(s.error, 500) : null,
      })),
    },
    summary: {
      totalFindings: report.summary.totalFindings,
      bySeverity: { ...report.summary.bySeverity },
      byScanner: { ...report.summary.byScanner },
    },
    findings: report.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      scanner: f.scanner,
      title: sanitizeReportText(f.title, 300),
      description: sanitizeReportText(f.description, 1000),
      severity: f.severity,
      confidence: f.confidence,
      location: { ...f.location },
      redactedEvidence: f.redactedEvidence ? sanitizeReportText(f.redactedEvidence, 240) : null,
      remediation: sanitizeReportText(f.remediation, 1000),
      references: [...f.references],
      fingerprint: f.fingerprint,
      suppressed: f.suppressed,
      suppressionReason: f.suppressionReason ? sanitizeReportText(f.suppressionReason, 300) : null,
      metadata: f.metadata ? sanitizeMetadataRecord(f.metadata) : null,
    })),
    riskAssessment: report.riskAssessment
      ? {
          status: report.riskAssessment.status,
          posture: { ...report.riskAssessment.posture },
          assessedFindings: report.riskAssessment.assessedFindings.map((a) => ({
            ...a,
            reasons: a.reasons.map((r) => sanitizeReportText(r, 300)),
          })),
          unassessedFingerprints: [...report.riskAssessment.unassessedFingerprints],
          correlations: report.riskAssessment.correlations.map((c) => ({
            ...c,
            explanation: sanitizeReportText(c.explanation, 500),
            evidence: c.evidence.map((e) => sanitizeReportText(e, 300)),
          })),
          attackChains: report.riskAssessment.attackChains.map((ch) => ({
            ...ch,
            entryPoint: sanitizeReportText(ch.entryPoint, 200),
            potentialImpact: sanitizeReportText(ch.potentialImpact, 300),
            evidence: ch.evidence.map((e) => sanitizeReportText(e, 300)),
          })),
          remediationPlans: report.riskAssessment.remediationPlans.map((p) => ({
            ...p,
            rootCause: sanitizeReportText(p.rootCause, 300),
            recommendedActions: p.recommendedActions.map((a) => sanitizeReportText(a, 400)),
            verificationSteps: p.verificationSteps.map((v) => sanitizeReportText(v, 400)),
          })),
          durationMs: report.riskAssessment.durationMs,
          error: report.riskAssessment.error
            ? sanitizeReportText(report.riskAssessment.error, 500)
            : null,
        }
      : null,
    diagnostics: report.diagnostics.map((d) => ({
      source: d.source,
      level: d.level,
      code: d.code,
      message: sanitizeReportText(d.message, 500),
      file: d.file,
    })),
  };
}

/**
 * Serialize a NormalizedReport into deterministic JSON (pretty or compact).
 */
export function formatJsonReport(
  report: NormalizedReport,
  options: JsonReporterOptions = {}
): string {
  const obj = buildJsonReportObject(report);
  const pretty = options.pretty ?? true;
  return pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj);
}

/**
 * Runtime structural validator against the JsonReportV1 contract (schemas/report.schema.json).
 */
export function validateJsonReportStructure(input: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['Root must be a JSON object'] };
  }
  const obj = input as Record<string, unknown>;

  if (obj.schemaVersion !== '1.0.0') errors.push('schemaVersion must be "1.0.0"');
  if (!obj.tool || typeof obj.tool !== 'object') errors.push('tool object is required');
  if (!obj.scan || typeof obj.scan !== 'object') errors.push('scan object is required');
  if (!obj.summary || typeof obj.summary !== 'object') errors.push('summary object is required');
  if (!Array.isArray(obj.findings)) errors.push('findings array is required');
  if (obj.riskAssessment !== null && typeof obj.riskAssessment !== 'object') {
    errors.push('riskAssessment must be object or null');
  }
  if (!Array.isArray(obj.diagnostics)) errors.push('diagnostics array is required');

  return { valid: errors.length === 0, errors };
}
