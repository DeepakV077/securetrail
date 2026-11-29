// src/reporting/types.ts
// Strongly typed reporting contracts for Terminal, Versioned JSON (1.0.0), and SARIF 2.1.0.

import { ScanCoverageSummary, ScannerCoverageSummary, ScannerStatus } from '../core/engine/scanContext';
import { Confidence, ScannerCategory, Severity } from '../core/findings/finding';
import {
  AssessedFinding,
  AttackChain,
  FindingCorrelation,
  RemediationPlan,
  RemediationPriority,
  SecurityPosture,
} from '../risk/types';

export type ReportFormat = 'terminal' | 'json' | 'sarif';

export interface ReportingOptions {
  format: ReportFormat;
  noColor?: boolean;
  verbose?: boolean;
  minPriority?: RemediationPriority;
  outputFile?: string;
}

export interface NormalizedLocation {
  file: string;
  startLine: number;
  endLine: number | null;
  startColumn: number | null;
  endColumn: number | null;
}

export interface NormalizedFinding {
  id: string;
  ruleId: string;
  scanner: ScannerCategory;
  title: string;
  description: string;
  severity: Severity;
  confidence: Confidence;
  location: NormalizedLocation;
  redactedEvidence: string | null;
  remediation: string;
  references: string[];
  fingerprint: string;
  suppressed: boolean;
  suppressionReason: string | null;
  metadata: Record<string, unknown> | null;
}

export interface NormalizedScannerStatus {
  scannerId: ScannerCategory;
  scannerName: string;
  scannerVersion: string;
  status: ScannerStatus;
  durationMs: number;
  findingsCount: number;
  coverage?: ScannerCoverageSummary;
  error: string | null;
}

export interface NormalizedDiagnostic {
  source: 'scanner' | 'filesystem' | 'risk';
  level: 'info' | 'warning' | 'error';
  code: string;
  message: string;
  file: string | null;
}

export interface NormalizedRiskAssessment {
  status: 'success' | 'partial' | 'failed';
  posture: SecurityPosture;
  assessedFindings: AssessedFinding[];
  unassessedFingerprints: string[];
  correlations: FindingCorrelation[];
  attackChains: AttackChain[];
  remediationPlans: RemediationPlan[];
  durationMs: number;
  error: string | null;
}

export interface ReportSummary {
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  byScanner: Record<ScannerCategory, number>;
}

export interface NormalizedReport {
  schemaVersion: '1.0.0';
  tool: {
    name: 'SecureTrail';
    version: string;
  };
  scan: {
    target: string;
    status: 'success' | 'partial' | 'failed';
    hasFailures: boolean;
    timestamp: string;
    durationMs: number;
    aggregateScannerMs?: number;
    coverage?: ScanCoverageSummary;
    scanners: NormalizedScannerStatus[];
  };
  summary: ReportSummary;
  findings: NormalizedFinding[];
  riskAssessment: NormalizedRiskAssessment | null;
  diagnostics: NormalizedDiagnostic[];
}

export type JsonReportV1 = NormalizedReport;
