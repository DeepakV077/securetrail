// src/core/findings/finding.ts
// Unified finding model shared across all SecureTrail scanners, risk engine, and reporters.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';
export type ScannerCategory = 'secrets' | 'environment' | 'dependencies' | 'sast';

export interface FindingLocation {
  file: string;
  startLine: number;
  endLine?: number;
  startColumn?: number;
  endColumn?: number;
}

export interface FindingRiskAssessment {
  level: Severity;
  score: number;
  exploitability: 'high' | 'medium' | 'low';
  impact: 'high' | 'medium' | 'low';
  reasons: string[];
}

export interface SuppressionMetadata {
  suppressed: boolean;
  reason?: string;
  source?: 'inline' | 'config' | 'allowlist';
}

export interface Finding {
  id: string;
  ruleId: string;
  scanner: ScannerCategory;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  risk: FindingRiskAssessment;
  location: FindingLocation;
  redactedEvidence?: string;
  remediation: string;
  references?: string[];
  fingerprint: string;
  suppression?: SuppressionMetadata;
  metadata?: Record<string, unknown>;
}

/**
 * Raw finding emitted by a scanner prior to normalization,
 * fingerprinting, redaction enforcement, and risk enrichment.
 */
export interface RawFinding {
  ruleId: string;
  scanner: ScannerCategory;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  location: FindingLocation;
  evidence?: string;
  remediation: string;
  references?: string[];
  fingerprintDiscriminator?: string;
  suppression?: SuppressionMetadata;
  metadata?: Record<string, unknown>;
  risk?: FindingRiskAssessment;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export const CONFIDENCE_ORDER: Record<Confidence, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Runtime validation for normalized Finding objects.
 */
export function validateFinding(finding: Finding): void {
  if (!finding.id || !finding.ruleId) {
    throw new Error('Finding must have non-empty id and ruleId');
  }
  if (!finding.location || !finding.location.file) {
    throw new Error(`Finding ${finding.ruleId} must have a valid location.file`);
  }
  if (!Number.isInteger(finding.location.startLine) || finding.location.startLine < 1) {
    throw new Error(`Finding ${finding.ruleId} must have startLine >= 1`);
  }
  if (!finding.fingerprint) {
    throw new Error(`Finding ${finding.ruleId} must have a deterministic fingerprint`);
  }
}
