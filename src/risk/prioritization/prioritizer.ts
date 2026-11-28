// src/risk/prioritization/prioritizer.ts
// Deterministic P0-P4 prioritization and root-cause-based remediation grouping.

import { Finding } from '../../core/findings/finding';
import {
  AssessedFinding,
  AttackChain,
  RemediationPlan,
  RemediationPriority,
} from '../types';
import { buildDeterministicId } from '../utils/deterministicId';

export function assignPriority(
  assessed: Omit<AssessedFinding, 'priority' | 'priorityReason'>,
  chains: readonly AttackChain[]
): { priority: RemediationPriority; priorityReason: string } {
  const inHighConfidenceChain = chains.some(
    (c) => c.confidence === 'high' && c.riskScore >= 85 && c.relatedFingerprints.includes(assessed.fingerprint)
  );
  const hasHighExposure =
    assessed.exposureAssessment.classification === 'git-tracked-secret' ||
    assessed.exposureAssessment.classification === 'external-confirmed';

  // P0 requires evidence-backed severe exploitation, confirmed high-impact exposure, or high-conf critical chain.
  // Critical severity + high confidence alone does NOT automatically produce P0 without exposure/chain justification.
  if (
    inHighConfidenceChain ||
    (assessed.riskScore >= 90 && hasHighExposure) ||
    (assessed.originalSeverity === 'critical' && assessed.originalConfidence === 'high' && hasHighExposure)
  ) {
    return {
      priority: 'P0',
      priorityReason: inHighConfidenceChain
        ? 'Member of high-confidence critical attack chain'
        : `Risk score ${assessed.riskScore} with confirmed exposure (${assessed.exposureAssessment.classification})`,
    };
  }

  if (
    assessed.riskScore >= 70 ||
    (assessed.originalSeverity === 'critical' && assessed.originalConfidence === 'high')
  ) {
    return {
      priority: 'P1',
      priorityReason: `High risk score (${assessed.riskScore}) or critical finding without confirmed external exposure`,
    };
  }

  if (assessed.riskScore >= 45) {
    return {
      priority: 'P2',
      priorityReason: `Moderate-to-high risk score (${assessed.riskScore}) with credible security impact`,
    };
  }

  if (assessed.riskScore >= 20) {
    return {
      priority: 'P3',
      priorityReason: `Moderate/limited risk score (${assessed.riskScore})`,
    };
  }

  return {
    priority: 'P4',
    priorityReason: `Low/informational risk score (${assessed.riskScore})`,
  };
}

const PRIORITY_RANK: Record<RemediationPriority, number> = {
  P0: 5,
  P1: 4,
  P2: 3,
  P3: 2,
  P4: 1,
};

export function buildRemediationPlans(
  findings: readonly Finding[],
  assessedMap: Map<string, AssessedFinding>,
  chains: readonly AttackChain[]
): RemediationPlan[] {
  const groups = new Map<
    string,
    { rootCause: string; findings: Finding[]; actions: Set<string>; verifications: Set<string> }
  >();

  for (const f of findings) {
    const assessed = assessedMap.get(f.fingerprint);
    if (!assessed) continue;

    // Group by verified root cause (not merely ruleId!)
    let groupKey: string;
    let rootCause: string;
    const actions: string[] = [];
    const verifications: string[] = [];

    if (f.scanner === 'secrets' || f.ruleId === 'ENV-002' || f.ruleId === 'ENV-004') {
      groupKey = `credential-file:${f.location.file}`;
      rootCause = `Credential exposure or untracked secret material in ${f.location.file}`;
      actions.push(`1. Containment: Remove exposed credential(s) from ${f.location.file} and ensure .gitignore covers it.`);
      actions.push('2. Rotation: Revoke and rotate all exposed credentials at the provider immediately.');
      actions.push('3. Prevention: Inject secrets via a secret manager or CI/CD environment store.');
      verifications.push(`Re-run "securetrail scan --secrets --environment" and verify ${f.location.file} reports zero credential findings.`);
    } else if (f.scanner === 'dependencies' && f.metadata?.packageName) {
      const pkg = String(f.metadata.packageName);
      const ver = String(f.metadata.installedVersion ?? 'unresolved');
      groupKey = `dependency:${pkg}@${ver}`;
      rootCause = `Vulnerable or flagged dependency ${pkg}@${ver}`;
      actions.push(f.remediation);
      verifications.push(`Verify lockfile resolves ${pkg} to a patched version and re-run "securetrail scan --dependencies".`);
    } else if (f.ruleId === 'ENV-001') {
      groupKey = 'gitignore-coverage';
      rootCause = 'Environment file(s) missing from .gitignore';
      actions.push('Add ".env*" (excluding ".env.example") to .gitignore.');
      verifications.push('Run "git status" and "securetrail scan --environment" to confirm .env files are ignored.');
    } else {
      // Independent correction per unique file + rule + line
      groupKey = `single:${f.fingerprint}`;
      rootCause = `${f.title} (${f.location.file}:${f.location.startLine})`;
      actions.push(f.remediation);
      verifications.push(`Re-run SecureTrail targeting ${f.location.file} to confirm resolution.`);
    }

    if (!groups.has(groupKey)) {
      groups.set(groupKey, {
        rootCause,
        findings: [],
        actions: new Set(),
        verifications: new Set(),
      });
    }
    const grp = groups.get(groupKey)!;
    grp.findings.push(f);
    for (const a of actions) grp.actions.add(a);
    for (const v of verifications) grp.verifications.add(v);
  }

  const plans: RemediationPlan[] = [];
  for (const [groupKey, grp] of groups.entries()) {
    const fps = grp.findings.map((f) => f.fingerprint).sort();
    let maxPriority: RemediationPriority = 'P4';
    let maxScore = 0;
    for (const fp of fps) {
      const a = assessedMap.get(fp);
      if (!a) continue;
      if (PRIORITY_RANK[a.priority] > PRIORITY_RANK[maxPriority]) maxPriority = a.priority;
      if (a.riskScore > maxScore) maxScore = a.riskScore;
    }

    const relatedChainIds = chains
      .filter((c) => c.relatedFingerprints.some((fp) => fps.includes(fp)))
      .map((c) => c.id)
      .sort();

    plans.push({
      id: buildDeterministicId('rem', [groupKey, ...fps]),
      relatedFingerprints: fps,
      rootCause: grp.rootCause,
      recommendedActions: Array.from(grp.actions),
      priority: maxPriority,
      expectedRiskReduction: maxScore,
      verificationSteps: Array.from(grp.verifications),
      relatedChainIds,
    });
  }

  plans.sort(
    (a, b) =>
      PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority] ||
      b.expectedRiskReduction - a.expectedRiskReduction ||
      a.id.localeCompare(b.id)
  );

  return plans;
}
