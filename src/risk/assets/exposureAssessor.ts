// src/risk/assets/exposureAssessor.ts
// Independent exposure assessment (max 8 points).
// Never infers network accessibility solely from filenames; keeps unknown factors explicit.

import { Finding } from '../../core/findings/finding';
import { ExposureAssessment } from '../types';

const MAX_EXPOSURE_POINTS = 8;

export function assessExposure(
  finding: Finding,
  allFindingsInFile: readonly Finding[]
): ExposureAssessment {
  const unknownFactors: string[] = [];
  const evidence: string[] = [];

  // 1. Git-tracked environment/secret file
  const hasGitTrackedEnv = allFindingsInFile.some((f) => f.ruleId === 'ENV-002');
  if (finding.ruleId === 'ENV-002' || (finding.scanner === 'secrets' && hasGitTrackedEnv)) {
    evidence.push('File is tracked in Git index/history');
    return {
      classification: 'git-tracked-secret',
      points: 8,
      maxPoints: MAX_EXPOSURE_POINTS,
      evidence,
      unknownFactors,
    };
  }

  // 2. Publicly exposed framework/client config (ENV-007..012) or DOM XSS/Redirect
  if (
    /^ENV-0(?:07|08|09|10|11|12)$/.test(finding.ruleId) ||
    finding.ruleId === 'SAST-006' ||
    finding.ruleId === 'SAST-007'
  ) {
    evidence.push('Exposed in client-side bundle or browser DOM context');
    return {
      classification: 'public-config',
      points: 7,
      maxPoints: MAX_EXPOSURE_POINTS,
      evidence,
      unknownFactors,
    };
  }

  // 3. Confirmed HTTP untrusted input source (observed in SAST metadata)
  const sourceName = typeof finding.metadata?.source === 'string' ? finding.metadata.source : '';
  if (sourceName.startsWith('req.') || sourceName.startsWith('request.') || sourceName.startsWith('ctx.')) {
    evidence.push(`Observed HTTP request input source (${sourceName})`);
    unknownFactors.push('Authentication middleware presence on route not statically verified');
    return {
      classification: 'external-confirmed',
      points: 7,
      maxPoints: MAX_EXPOSURE_POINTS,
      evidence,
      unknownFactors,
    };
  }

  // 4. Environment file not in .gitignore (ENV-001) or Git history secret
  if (finding.ruleId === 'ENV-001' || Boolean(finding.metadata?.commitHash)) {
    evidence.push('Potential VCS exposure (.gitignore gap or historical commit)');
    return {
      classification: 'git-tracked-secret',
      points: 6,
      maxPoints: MAX_EXPOSURE_POINTS,
      evidence,
      unknownFactors,
    };
  }

  // 5. Dependency findings: direct vs transitive without runtime reachability proof
  if (finding.scanner === 'dependencies') {
    unknownFactors.push('Runtime call-graph reachability to vulnerable package function is unknown');
    return {
      classification: 'unknown',
      points: 4,
      maxPoints: MAX_EXPOSURE_POINTS,
      evidence: ['Dependency present in lockfile/manifest'],
      unknownFactors,
    };
  }

  unknownFactors.push('Network exposure and authentication boundary could not be determined statically');
  return {
    classification: 'unknown',
    points: 3,
    maxPoints: MAX_EXPOSURE_POINTS,
    evidence: ['Exposure context not directly observed'],
    unknownFactors,
  };
}
