// src/risk/scoring/riskScorer.ts
// Deterministic, explainable 0-100 risk scoring model across 5 dimensions:
// Severity (40) + Exploitability (25) + Impact (20) + Exposure (8) + Asset Criticality (7) * Confidence Multiplier.

import { Confidence, Finding, Severity } from '../../core/findings/finding';
import {
  AssetClassification,
  ExposureAssessment,
  RiskConfig,
  RiskLevel,
  RiskScoreBreakdown,
} from '../types';

const SEVERITY_POINTS: Record<Severity, number> = {
  critical: 40,
  high: 30,
  medium: 20,
  low: 10,
  info: 2,
};

export function riskLevelFromScore(score: number): RiskLevel {
  if (score >= 90) return 'critical';
  if (score >= 70) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 15) return 'low';
  return 'info';
}

function evaluateExploitability(
  finding: Finding,
  exposure: ExposureAssessment
): { points: number; evidence: string[]; isInferred: boolean; unknownFactors: string[] } {
  const evidence: string[] = [];
  const unknownFactors: string[] = [];

  if (finding.scanner === 'sast') {
    const pathArr = Array.isArray(finding.metadata?.path) ? finding.metadata?.path : null;
    if (pathArr && pathArr.length > 0) {
      evidence.push(`Observed source-to-sink taint flow (${pathArr.length} step(s))`);
      return {
        points: exposure.classification === 'external-confirmed' ? 22 : 18,
        evidence,
        isInferred: false,
        unknownFactors,
      };
    }
    evidence.push('Contextual or structural AST pattern match');
    unknownFactors.push('No explicit untrusted data-flow path observed');
    return { points: 12, evidence, isInferred: true, unknownFactors };
  }

  if (finding.scanner === 'secrets') {
    if (exposure.classification === 'git-tracked-secret') {
      evidence.push('Credential pattern found in VCS-exposed or untracked-ignore file');
      return { points: 22, evidence, isInferred: false, unknownFactors };
    }
    evidence.push('Credential pattern detected locally');
    unknownFactors.push('Whether credential is active/revoked cannot be verified statically');
    return { points: 15, evidence, isInferred: true, unknownFactors };
  }

  if (finding.scanner === 'dependencies') {
    const isDirect = finding.metadata?.isDirect === true;
    const isDev = finding.metadata?.isDev === true || finding.metadata?.dependencyScope === 'dev';
    const isOptional =
      finding.metadata?.isOptional === true || finding.metadata?.dependencyScope === 'optional';
    const isPeer = finding.metadata?.isPeer === true || finding.metadata?.dependencyScope === 'peer';
    const hasFix = Array.isArray(finding.metadata?.fixedVersions) && finding.metadata!.fixedVersions.length > 0;
    if (finding.ruleId.startsWith('DEP-00') && /^DEP-00[1-5]$/.test(finding.ruleId)) {
      evidence.push(isDirect ? 'Direct dependency with matching advisory' : 'Transitive dependency with matching advisory');
      if (isDev) {
        evidence.push('Development-only dependency (not bundled in production runtime; still relevant to CI/CD & developer workstations)');
      } else if (isOptional) {
        evidence.push('Optional dependency (may not be active in all runtime environments)');
      } else if (isPeer) {
        evidence.push('Peer dependency (resolved by host package at runtime)');
      }
      if (hasFix) evidence.push('Patched version available');
      unknownFactors.push('Application call-path reachability to vulnerable API is unknown');
      const points = isDev
        ? isDirect ? 10 : 7
        : isOptional || isPeer
          ? isDirect ? 12 : 9
          : isDirect ? 16 : 12;
      return { points, evidence, isInferred: true, unknownFactors };
    }
    evidence.push('Dependency hygiene/lockfile metadata finding');
    return { points: 6, evidence, isInferred: true, unknownFactors };
  }

  // Environment scanner
  if (finding.ruleId === 'ENV-013' || finding.ruleId === 'ENV-017') {
    evidence.push('Security control explicitly disabled in configuration');
    return { points: 20, evidence, isInferred: false, unknownFactors };
  }
  if (finding.ruleId === 'ENV-002') {
    evidence.push('Environment file tracked in Git');
    return { points: 21, evidence, isInferred: false, unknownFactors };
  }
  evidence.push('Environment configuration weakness');
  return { points: 10, evidence, isInferred: true, unknownFactors };
}

function evaluateImpact(finding: Finding): { points: number; reason: string } {
  const r = finding.ruleId;
  if (
    r === 'SAST-003' ||
    r === 'SAST-004' ||
    r === 'SEC-SECRET-016' ||
    r === 'SEC-SECRET-001' ||
    r === 'SEC-SECRET-002' ||
    r === 'ENV-017'
  ) {
    return { points: 20, reason: 'Potential code execution, admin cloud compromise, or auth bypass' };
  }
  if (
    r === 'SAST-001' ||
    r === 'SAST-010' ||
    r === 'SAST-011' ||
    r === 'SAST-012' ||
    r === 'SEC-SECRET-013' ||
    r === 'ENV-002' ||
    r === 'ENV-013' ||
    r === 'DEP-001'
  ) {
    return { points: 17, reason: 'High confidentiality/integrity impact (DB, filesystem, SSRF, or critical dep)' };
  }
  if (finding.severity === 'high') {
    return { points: 14, reason: 'Significant security impact from high-severity finding' };
  }
  if (finding.severity === 'medium') {
    return { points: 10, reason: 'Moderate security impact' };
  }
  if (finding.severity === 'low') {
    return { points: 5, reason: 'Limited security impact' };
  }
  return { points: 2, reason: 'Informational finding' };
}

export function scoreFinding(
  finding: Finding,
  asset: AssetClassification,
  exposure: ExposureAssessment,
  config: RiskConfig
): { riskScore: number; riskLevel: RiskLevel; breakdown: RiskScoreBreakdown } {
  const sevPoints = SEVERITY_POINTS[finding.severity];
  const exploit = evaluateExploitability(finding, exposure);
  const impact = evaluateImpact(finding);

  const multMap: Record<Confidence, number> = config.scoring.confidenceMultipliers;
  const confidenceMultiplier = multMap[finding.confidence] ?? 1.0;

  const rawTotal =
    sevPoints + exploit.points + impact.points + exposure.points + asset.points;
  const finalScore = Math.round(Math.min(100, Math.max(0, rawTotal * confidenceMultiplier)));

  const unknownFactors = Array.from(
    new Set([
      ...exposure.unknownFactors,
      ...exploit.unknownFactors,
      ...(asset.isUnknown ? ['Asset criticality is unknown'] : []),
    ])
  );

  return {
    riskScore: finalScore,
    riskLevel: riskLevelFromScore(finalScore),
    breakdown: {
      severity: {
        points: sevPoints,
        max: 40,
        reason: `Original scanner severity "${finding.severity}"`,
      },
      exploitability: {
        points: exploit.points,
        max: 25,
        evidence: exploit.evidence,
        isInferred: exploit.isInferred,
      },
      impact: {
        points: impact.points,
        max: 20,
        reason: impact.reason,
      },
      exposure: {
        points: exposure.points,
        max: 8,
        classification: exposure.classification,
      },
      assetCriticality: {
        points: asset.points,
        max: 7,
        classification: asset.category,
      },
      confidenceMultiplier,
      rawTotal,
      finalScore,
      unknownFactors,
    },
  };
}
