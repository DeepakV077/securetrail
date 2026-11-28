// src/core/findings/normalizer.ts
// Normalizes RawFindings into validated, redacted, fingerprinted, deduplicated Findings.

import {
  CONFIDENCE_ORDER,
  Finding,
  FindingRiskAssessment,
  RawFinding,
  SEVERITY_ORDER,
  Severity,
  validateFinding,
} from './finding';
import {
  computeFingerprint,
  findingIdFromFingerprint,
  normalizeRelativePath,
} from './fingerprint';
import { redactEvidence } from '../../utils/redaction/redactor';

const FORBIDDEN_METADATA_KEYS = new Set([
  'rawvalue',
  'raw_value',
  'secret',
  'rawsecret',
  'raw_secret',
  'password',
  'token',
  'apikey',
  'api_key',
  'value',
]);

const DEFAULT_RISK_SCORES: Record<Severity, number> = {
  critical: 95,
  high: 75,
  medium: 50,
  low: 25,
  info: 10,
};

/**
 * Strip forbidden secret-bearing keys from finding metadata.
 */
function sanitizeMetadata(
  metadata?: Record<string, unknown>,
  knownSecrets: readonly string[] = []
): Record<string, unknown> | undefined {
  if (!metadata) return undefined;

  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(metadata)) {
    if (FORBIDDEN_METADATA_KEYS.has(k.toLowerCase())) {
      continue;
    }
    if (typeof v === 'string') {
      cleaned[k] = redactEvidence(v, knownSecrets, 500);
    } else {
      cleaned[k] = v;
    }
  }

  return Object.keys(cleaned).length > 0 ? cleaned : undefined;
}

function buildBaselineRisk(raw: RawFinding): FindingRiskAssessment {
  if (raw.risk) return raw.risk;

  const impact: 'high' | 'medium' | 'low' =
    raw.severity === 'critical' || raw.severity === 'high'
      ? 'high'
      : raw.severity === 'medium'
        ? 'medium'
        : 'low';

  return {
    level: raw.severity,
    score: DEFAULT_RISK_SCORES[raw.severity],
    exploitability: raw.confidence,
    impact,
    reasons: [`Baseline risk derived from ${raw.severity} severity and ${raw.confidence} confidence`],
  };
}

/**
 * Normalize a single RawFinding into a validated Finding.
 */
export function normalizeFinding(
  raw: RawFinding,
  projectRoot: string,
  knownSecrets: readonly string[] = []
): Finding {
  const relFile = normalizeRelativePath(projectRoot, raw.location.file);
  const startLine = Math.max(1, Math.trunc(raw.location.startLine || 1));

  const fingerprint = computeFingerprint({
    ruleId: raw.ruleId,
    scanner: raw.scanner,
    file: relFile,
    startLine,
    discriminator: raw.fingerprintDiscriminator,
  });

  const redactedEvidence = raw.evidence
    ? redactEvidence(raw.evidence, knownSecrets)
    : undefined;

  const finding: Finding = {
    id: findingIdFromFingerprint(fingerprint),
    ruleId: raw.ruleId,
    scanner: raw.scanner,
    title: raw.title,
    description: redactEvidence(raw.description, knownSecrets, 1000),
    severity: raw.severity,
    confidence: raw.confidence,
    risk: buildBaselineRisk(raw),
    location: {
      file: relFile,
      startLine,
      ...(raw.location.endLine !== undefined
        ? { endLine: Math.max(startLine, Math.trunc(raw.location.endLine)) }
        : {}),
      ...(raw.location.startColumn !== undefined
        ? { startColumn: Math.max(0, Math.trunc(raw.location.startColumn)) }
        : {}),
      ...(raw.location.endColumn !== undefined
        ? { endColumn: Math.max(0, Math.trunc(raw.location.endColumn)) }
        : {}),
    },
    ...(redactedEvidence ? { redactedEvidence } : {}),
    remediation: raw.remediation,
    ...(raw.references?.length ? { references: [...raw.references] } : {}),
    fingerprint,
    ...(raw.suppression ? { suppression: raw.suppression } : {}),
  };

  const safeMetadata = sanitizeMetadata(raw.metadata, knownSecrets);
  if (safeMetadata) {
    finding.metadata = safeMetadata;
  }

  validateFinding(finding);
  return finding;
}

/**
 * Deduplicate findings by fingerprint.
 * When duplicates exist, keep the entry with higher severity, then higher confidence.
 * Returns deterministically sorted findings.
 */
export function deduplicateFindings(findings: readonly Finding[]): Finding[] {
  const byFingerprint = new Map<string, Finding>();

  for (const finding of findings) {
    const existing = byFingerprint.get(finding.fingerprint);
    if (!existing) {
      byFingerprint.set(finding.fingerprint, finding);
      continue;
    }

    const sevDiff = SEVERITY_ORDER[finding.severity] - SEVERITY_ORDER[existing.severity];
    const confDiff = CONFIDENCE_ORDER[finding.confidence] - CONFIDENCE_ORDER[existing.confidence];
    if (sevDiff > 0 || (sevDiff === 0 && confDiff > 0)) {
      byFingerprint.set(finding.fingerprint, finding);
    }
  }

  return Array.from(byFingerprint.values()).sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.location.file.localeCompare(b.location.file);
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = a.location.startLine - b.location.startLine;
    if (lineDiff !== 0) return lineDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });
}
