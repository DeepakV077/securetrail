// src/scanners/secrets/types.ts
// Types and configuration for the Milestone 2 Secret Detection Service.

import { Confidence, Severity } from '../../core/findings/finding';
import { GitFileStatus } from '../../utils/git/gitContext';

export interface SecretRuleDefinition {
  id: string;
  name: string;
  description: string;
  rationale: string;
  defaultSeverity: Severity;
  confidenceGuidance: string;
  remediation: string;
  tags: string[];
}

export interface CustomSecretRule {
  id?: string;
  name: string;
  pattern: string;
  flags?: string;
  severity?: Severity;
  confidence?: Confidence;
  remediation?: string;
}

export interface SecretScannerConfig {
  enabledRules?: string[];
  disabledRules?: string[];
  severityOverrides?: Record<string, Severity>;
  allowlistValues?: string[];
  allowlistPatterns?: string[];
  placeholderValues?: string[];
  customRules?: CustomSecretRule[];
  hexEntropyThreshold?: number;
  base64EntropyThreshold?: number;
  gitHistory?: boolean;
  gitHistoryMaxCommits?: number;
  gitHistoryTimeoutMs?: number;
  allowedExtensions?: string[];
  allowedFilenames?: string[];
}

export interface ContextSignals {
  variableName?: string;
  isAssignment: boolean;
  isComment: boolean;
  isTestFixture: boolean;
  isExampleOrDoc: boolean;
  isPlaceholder: boolean;
  isEnvTemplate: boolean;
  isEnvFile?: boolean;
  gitStatus?: GitFileStatus;
  surroundingText: string;
  isKeyNameEcho?: boolean;
  isPathOrRoute?: boolean;
  isNonCredentialDescriptor?: boolean;
  isProseMessage?: boolean;
  isTranslatedUiLabel?: boolean;
  isEnvReferenceName?: boolean;
  isPublicClientIdentifier?: boolean;
}

export interface RawSecretMatch {
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  baseConfidence: Confidence;
  matchedValue: string;
  additionalRedactValues?: string[];
  startLine: number;
  endLine?: number;
  startColumn?: number;
  endColumn?: number;
  lineText: string;
  variableName?: string;
  remediation: string;
  references?: string[];
  discriminator?: string;
}
