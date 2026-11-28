// src/scanners/secrets/utils/confidence.ts
// Adjusts confidence and severity based on contextual signals.

import { Confidence, Severity } from '../../../core/findings/finding';
import { ContextSignals } from '../types';

export interface ClassificationResult {
  confidence: Confidence;
  severity: Severity;
  shouldSuppress: boolean;
  contextClassification: string;
  contextDimensions: string[];
  rationale: string;
}

/**
 * Adjust confidence and severity using context signals.
 * Note: Real provider-formatted secrets in test/example/gitignored files are NOT silently suppressed,
 * though their confidence/severity may be contextualized unless they are obvious placeholders.
 */
export function classifySecretConfidence(
  baseConfidence: Confidence,
  baseSeverity: Severity,
  signals: ContextSignals,
  isProviderSpecific: boolean
): ClassificationResult {
  if (signals.isPlaceholder) {
    return {
      confidence: 'low',
      severity: 'info',
      shouldSuppress: true,
      contextClassification: 'placeholder',
      contextDimensions: ['placeholder'],
      rationale: 'Suppressed: value matches a known placeholder or template pattern.',
    };
  }

  let confidence: Confidence = baseConfidence;
  let severity: Severity = baseSeverity;
  const dimensions: string[] = [];
  const reasons: string[] = [];

  if (signals.isEnvTemplate && !isProviderSpecific) {
    return {
      confidence: 'low',
      severity: 'info',
      shouldSuppress: true,
      contextClassification: 'env_template',
      contextDimensions: ['env_template'],
      rationale: 'Suppressed: generic value in an .env template file.',
    };
  }

  if (signals.isEnvFile) {
    if (signals.gitStatus === 'ignored') {
      dimensions.push('gitignored_env');
      if (isProviderSpecific) {
        severity = severity === 'critical' ? 'medium' : 'low';
        confidence = 'medium';
        reasons.push('local .env file is Git-ignored (not tracked in repository); verify it was never committed');
      } else {
        severity = 'info';
        confidence = 'low';
        reasons.push('generic credential in Git-ignored local .env file');
      }
    } else if (signals.gitStatus === 'tracked') {
      dimensions.push('git_tracked_env');
      confidence = 'high';
      reasons.push('Git-tracked .env file — credential is exposed in repository history');
    } else if (signals.gitStatus === 'untracked') {
      dimensions.push('untracked_env');
      reasons.push('untracked .env file without .gitignore protection');
    } else {
      dimensions.push('env_file');
    }
  }

  if (signals.isTestFixture) {
    dimensions.push('test_fixture');
    if (!isProviderSpecific) {
      confidence = 'low';
      if (severity === 'critical' || severity === 'high') {
        severity = 'low';
      }
    }
    reasons.push('located in a test or fixture file');
  }

  if (signals.isExampleOrDoc && !isProviderSpecific) {
    dimensions.push('documentation');
    confidence = 'low';
    if (severity === 'critical' || severity === 'high') {
      severity = 'medium';
    }
    reasons.push('located in documentation');
  }

  if (signals.isComment && !isProviderSpecific) {
    dimensions.push('comment');
    if (confidence === 'high') confidence = 'medium';
    reasons.push('appears inside a comment');
  }

  const contextClassification =
    dimensions.includes('gitignored_env') && dimensions.includes('test_fixture')
      ? 'gitignored_test_env'
      : (dimensions[0] ?? 'source_code');

  return {
    confidence,
    severity,
    shouldSuppress: false,
    contextClassification,
    contextDimensions: dimensions.length > 0 ? dimensions : ['source_code'],
    rationale: reasons.length > 0 ? `Context: ${reasons.join(', ')}.` : 'Direct credential match.',
  };
}
