// src/risk/posture/postureAssessor.ts
// Computes project-level security posture without hiding critical findings behind averages.

import { Finding, Severity } from '../../core/findings/finding';
import { riskLevelFromScore } from '../scoring/riskScorer';
import {
  AssessedFinding,
  AttackChain,
  FindingCorrelation,
  RemediationPlan,
  RemediationPriority,
  RiskLevel,
  SecurityPosture,
} from '../types';

export function assessSecurityPosture(
  allFindings: readonly Finding[],
  assessedFindings: readonly AssessedFinding[],
  unassessedFingerprints: readonly string[],
  correlations: readonly FindingCorrelation[],
  attackChains: readonly AttackChain[],
  remediationPlans: readonly RemediationPlan[],
  completeness: { isScanComplete?: boolean; isGraphTruncated?: boolean } = {}
): SecurityPosture {
  const riskDist: Record<RiskLevel, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const sevDist: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const prioDist: Record<RemediationPriority, number> = { P0: 0, P1: 0, P2: 0, P3: 0, P4: 0 };
  const byScanner: Record<string, number> = {};
  const byRuleCategory: Record<string, number> = {};

  for (const f of allFindings) {
    sevDist[f.severity]++;
    byScanner[f.scanner] = (byScanner[f.scanner] ?? 0) + 1;
    const prefix = f.ruleId.split('-')[0] || f.scanner;
    byRuleCategory[prefix] = (byRuleCategory[prefix] ?? 0) + 1;
  }

  const unassessedSet = new Set(unassessedFingerprints);
  const unassessedCriticalCount = allFindings.filter(
    (f) => unassessedSet.has(f.fingerprint) && f.severity === 'critical'
  ).length;

  let maxScore = 0;
  let sumScore = 0;
  for (const a of assessedFindings) {
    riskDist[a.riskLevel]++;
    prioDist[a.priority]++;
    if (a.riskScore > maxScore) maxScore = a.riskScore;
    sumScore += a.riskScore;
  }

  // Posture score never hides severe findings behind a low average:
  // weighted 70% peak risk + 30% mean risk (or 0 if no findings).
  const meanScore = assessedFindings.length > 0 ? sumScore / assessedFindings.length : 0;
  const overallRiskScore =
    assessedFindings.length === 0 ? 0 : Math.round(0.7 * maxScore + 0.3 * meanScore);

  const isScanComplete = completeness.isScanComplete ?? true;
  const isGraphTruncated = completeness.isGraphTruncated ?? false;
  const isComplete = isScanComplete && unassessedFingerprints.length === 0 && !isGraphTruncated;

  const baseExplanation =
    assessedFindings.length === 0
      ? 'No findings were assessed.'
      : `Calculated from ${assessedFindings.length} assessed finding(s) (70% peak risk ${maxScore} + 30% mean risk ${Math.round(meanScore)}).`;
  const incompleteNotes: string[] = [];
  if (!isScanComplete) incompleteNotes.push('underlying scan coverage was incomplete');
  if (unassessedFingerprints.length > 0) incompleteNotes.push(`${unassessedFingerprints.length} finding(s) exceeded analysis budget`);
  if (isGraphTruncated) incompleteNotes.push('correlation/attack-chain graph reached budget limits');

  return {
    totalFindings: allFindings.length,
    assessedFindings: assessedFindings.length,
    unassessedFindings: unassessedFingerprints.length,
    unassessedCriticalCount,
    overallRiskScore,
    overallRiskLevel: riskLevelFromScore(overallRiskScore),
    riskDistribution: riskDist,
    severityDistribution: sevDist,
    priorityDistribution: prioDist,
    correlationCount: correlations.length,
    attackChainCount: attackChains.length,
    byScanner,
    byRuleCategory,
    remediationPlanCount: remediationPlans.length,
    isComplete,
    isScanComplete,
    isGraphTruncated,
    disclaimer:
      'Security posture is a static risk prioritization indicator based on observed findings, not a security certification or runtime guarantee.',
    explanation:
      incompleteNotes.length > 0
        ? `${baseExplanation} Incomplete assessment: ${incompleteNotes.join('; ')}.`
        : baseExplanation,
  };
}
