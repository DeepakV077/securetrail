// src/risk/types.ts
// Contracts for Milestone 6 Risk Assessment & Security Intelligence Engine.
// Preserves Finding as the immutable detection output; produces independent AssessedFinding records.

import { Confidence, ScannerCategory, Severity } from '../core/findings/finding';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type RemediationPriority = 'P0' | 'P1' | 'P2' | 'P3' | 'P4';

export type AssetCategory =
  | 'authentication'
  | 'payment'
  | 'administration'
  | 'database'
  | 'api'
  | 'infrastructure'
  | 'user-data'
  | 'application'
  | 'test-fixture'
  | 'unknown';

export type ExposureClassification =
  | 'external-confirmed'
  | 'public-config'
  | 'git-tracked-secret'
  | 'internal-only'
  | 'auth-required'
  | 'unknown';

export interface AssetRule {
  pattern: string;
  category: AssetCategory;
  criticalityPoints?: number;
}

export interface AssetClassification {
  category: AssetCategory;
  points: number;
  maxPoints: number;
  evidence: string[];
  isUnknown: boolean;
}

export interface ExposureAssessment {
  classification: ExposureClassification;
  points: number;
  maxPoints: number;
  evidence: string[];
  unknownFactors: string[];
}

export interface RiskScoreBreakdown {
  severity: {
    points: number;
    max: number;
    reason: string;
  };
  exploitability: {
    points: number;
    max: number;
    evidence: string[];
    isInferred: boolean;
  };
  impact: {
    points: number;
    max: number;
    reason: string;
  };
  exposure: {
    points: number;
    max: number;
    classification: ExposureClassification;
  };
  assetCriticality: {
    points: number;
    max: number;
    classification: AssetCategory;
  };
  confidenceMultiplier: number;
  rawTotal: number;
  finalScore: number;
  unknownFactors: string[];
}

export interface RiskEvidence {
  kind: 'observed' | 'inferred';
  summary: string;
}

export interface AssessedFinding {
  fingerprint: string;
  ruleId: string;
  scanner: ScannerCategory;
  file: string;
  startLine: number;
  originalSeverity: Severity;
  originalConfidence: Confidence;
  riskScore: number;
  riskLevel: RiskLevel;
  priority: RemediationPriority;
  priorityReason: string;
  scoreBreakdown: RiskScoreBreakdown;
  assetClassification: AssetClassification;
  exposureAssessment: ExposureAssessment;
  evidence: RiskEvidence[];
  reasons: string[];
  cvssScore?: string;
}

export type CorrelationType =
  | 'credential-exposure'
  | 'public-config-to-code'
  | 'dependency-to-application'
  | 'shared-root-cause'
  | 'same-file-multi-weakness'
  | 'confirmed-dataflow';

export interface FindingCorrelation {
  id: string;
  type: CorrelationType;
  fingerprints: string[];
  confidence: Confidence;
  evidence: string[];
  explanation: string;
}

export type AttackChainTransitionType = 'confirmed-dataflow' | 'inferred-relationship';

export interface AttackChainStep {
  fingerprint: string;
  ruleId: string;
  stage: string;
  transitionType: AttackChainTransitionType;
  evidence: string;
}

export interface AttackChain {
  id: string;
  entryPoint: string;
  steps: AttackChainStep[];
  relatedFingerprints: string[];
  potentialImpact: string;
  riskScore: number;
  confidence: Confidence;
  priority: RemediationPriority;
  evidence: string[];
}

export interface RemediationPlan {
  id: string;
  relatedFingerprints: string[];
  rootCause: string;
  recommendedActions: string[];
  priority: RemediationPriority;
  expectedRiskReduction: number;
  verificationSteps: string[];
  relatedChainIds: string[];
}

export interface SecurityPosture {
  totalFindings: number;
  assessedFindings: number;
  unassessedFindings: number;
  unassessedCriticalCount: number;
  overallRiskScore: number;
  overallRiskLevel: RiskLevel;
  riskDistribution: Record<RiskLevel, number>;
  severityDistribution: Record<Severity, number>;
  priorityDistribution: Record<RemediationPriority, number>;
  correlationCount: number;
  attackChainCount: number;
  byScanner: Record<string, number>;
  byRuleCategory: Record<string, number>;
  remediationPlanCount: number;
  isComplete: boolean;
  isScanComplete?: boolean;
  isGraphTruncated?: boolean;
  disclaimer: string;
  explanation: string;
}

export interface ScanCoverageInput {
  overallStatus: 'success' | 'partial' | 'failed';
  scanners: readonly {
    scannerId: string;
    status: 'success' | 'partial' | 'timedOut' | 'cancelled' | 'failed' | 'skipped';
    diagnostics?: readonly { code?: string }[];
  }[];
  fileDiagnostics?: readonly { code: string }[];
}

export interface RiskGraphStats {
  nodeCount: number;
  edgeCount: number;
  chainCount: number;
  truncated: boolean;
}

export interface RiskDiagnostic {
  level: 'info' | 'warning' | 'error';
  code: string;
  message: string;
}

export interface RiskAssessmentResult {
  status: 'success' | 'partial' | 'failed';
  assessedFindings: AssessedFinding[];
  unassessedFingerprints: string[];
  correlations: FindingCorrelation[];
  attackChains: AttackChain[];
  remediationPlans: RemediationPlan[];
  posture: SecurityPosture;
  diagnostics: RiskDiagnostic[];
  graphStats?: RiskGraphStats;
  durationMs: number;
  error?: string;
}

export interface RiskConfig {
  enabled: boolean;
  scoring: {
    confidenceMultipliers: {
      high: number;
      medium: number;
      low: number;
    };
  };
  analysis: {
    maxFindingsAnalyzed: number;
    maxAnalysisTimeMs: number;
    maxCorrelationCandidates: number;
  };
  correlations: {
    enabled: boolean;
  };
  attackChains: {
    enabled: boolean;
    maxGraphDepth: number;
    maxChains: number;
    maxGraphNodes: number;
    maxGraphEdges: number;
  };
  prioritization: {
    enabled: boolean;
  };
  assetRules: AssetRule[];
  minPriority?: RemediationPriority;
}
