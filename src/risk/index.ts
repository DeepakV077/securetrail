// src/risk/index.ts
export { RiskEngine, DEFAULT_RISK_CONFIG } from './riskEngine';
export { classifyAsset } from './assets/assetClassifier';
export { assessExposure } from './assets/exposureAssessor';
export { scoreFinding, riskLevelFromScore } from './scoring/riskScorer';
export { correlateFindings } from './correlation/correlator';
export { buildAttackChains } from './attackChains/chainBuilder';
export { assignPriority, buildRemediationPlans } from './prioritization/prioritizer';
export { assessSecurityPosture } from './posture/postureAssessor';
export type {
  RiskLevel,
  RemediationPriority,
  AssetCategory,
  ExposureClassification,
  AssetRule,
  AssetClassification,
  ExposureAssessment,
  RiskScoreBreakdown,
  RiskEvidence,
  AssessedFinding,
  CorrelationType,
  FindingCorrelation,
  AttackChainTransitionType,
  AttackChainStep,
  AttackChain,
  RemediationPlan,
  SecurityPosture,
  RiskDiagnostic,
  RiskAssessmentResult,
  RiskConfig,
} from './types';
