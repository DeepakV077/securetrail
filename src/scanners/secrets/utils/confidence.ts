// src/scanners/secrets/utils/confidence.ts
// Adjusts confidence and severity based on contextual signals.

import { Confidence, Severity } from '../../../core/findings/finding';
import { ContextSignals } from '../types';

export interface ClassificationResult {
  confidence: Confidence;
  severity: Severity;
  shouldSuppress: boolean;
  rationale: string;
}

/**
 * Adjust confidence and severity using context signals.
 * Note: Real provider-formatted secrets in test/example files are NOT silently suppressed,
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
      rationale: 'Suppressed: value matches a known placeholder or template pattern.',
    };
  }

  let confidence: Confidence = baseConfidence;
  let severity: Severity = baseSeverity;
  const reasons: string[] = [];

  if (signals.isEnvTemplate && !isProviderSpecific) {
    return {
      confidence: 'low',
      severity: 'info',
      shouldSuppress: true,
      rationale: 'Suppressed: generic value in an .env template file.',
    };
  }

  if (signals.isTestFixture) {
    if (confidence === 'high' && !isProviderSpecific) {
      confidence = 'medium';
    } else if (confidence === 'medium' && !isProviderSpecific) {
      confidence = 'low';
    }
    reasons.push('located in a test or fixture file');
  }

  if (signals.isExampleOrDoc && !isProviderSpecific) {
    confidence = 'low';
    if (severity === 'critical' || severity === 'high') {
      severity = 'medium';
    }
    reasons.push('located in documentation');
  }

  if (signals.isComment && !isProviderSpecific) {
    if (confidence === 'high') confidence = 'medium';
    reasons.push('appears inside a comment');
  }

  return {
    confidence,
    severity,
    shouldSuppress: false,
    rationale: reasons.length > 0 ? `Context: ${reasons.join(', ')}.` : 'Direct credential match.',
  };
}
