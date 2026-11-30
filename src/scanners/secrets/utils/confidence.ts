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

  if (!isProviderSpecific) {
    if (signals.isKeyNameEcho) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'key_name_echo',
        contextDimensions: ['key_name_echo'],
        rationale: 'Suppressed: string echoes a field, header, or key identifier name rather than a secret.',
      };
    }
    if (signals.isPathOrRoute) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'path_or_route',
        contextDimensions: ['path_or_route'],
        rationale: 'Suppressed: value is a filesystem or URL route path rather than a credential.',
      };
    }
    if (signals.isEnvReferenceName) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'env_var_reference',
        contextDimensions: ['env_var_reference'],
        rationale: 'Suppressed: value names an environment variable key rather than a secret value.',
      };
    }
    if (signals.isTranslatedUiLabel) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'translated_ui_label',
        contextDimensions: ['translated_ui_label'],
        rationale: 'Suppressed: non-ASCII translated UI label rather than a hardcoded credential.',
      };
    }
    if (signals.isNonCredentialDescriptor && signals.isProseMessage) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'ui_validation_message',
        contextDimensions: ['non_credential_descriptor', 'ui_prose_message'],
        rationale: 'Suppressed: UI/validation descriptor property holding natural-language message text.',
      };
    }
    if (
      signals.isNonCredentialDescriptor &&
      signals.variableName &&
      /(?:Hash|Fingerprint|Checksum|Digest)$/i.test(signals.variableName)
    ) {
      return {
        confidence: 'low',
        severity: 'info',
        shouldSuppress: true,
        contextClassification: 'non_credential_descriptor',
        contextDimensions: ['non_credential_descriptor'],
        rationale: 'Suppressed: assigned to a cryptographic hash, fingerprint, checksum, or digest identifier.',
      };
    }
    if (signals.isNonCredentialDescriptor) {
      dimensions.push('non_credential_descriptor');
      confidence = 'low';
      severity = 'info';
      reasons.push('assigned to a non-credential metadata/UI/header/path descriptor identifier');
    } else if (signals.isProseMessage) {
      dimensions.push('ui_prose_message');
      confidence = 'low';
      severity = 'info';
      reasons.push('value resembles UI or validation message prose rather than a machine credential');
    }
  } else if (signals.isPublicClientIdentifier) {
    dimensions.push('public_client_config');
    confidence = 'low';
    if (severity === 'critical' || severity === 'high') {
      severity = 'medium';
    }
    reasons.push('appears in client-side public Firebase/Google configuration (verify HTTP referrer/app restrictions)');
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
