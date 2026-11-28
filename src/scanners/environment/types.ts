// src/scanners/environment/types.ts
// Types and configuration for the Milestone 3 Environment Security Service.

import { Severity } from '../../core/findings/finding';
import { Framework } from '../../types';

export interface EnvironmentScannerConfig {
  enabled?: boolean;
  sensitiveVarNames?: string[];
  additionalPublicPrefixes?: string[];
  excludedEnvFiles?: string[];
  requiredVars?: string[];
  frameworkOverride?: Framework;
  severityOverrides?: Record<string, Severity>;
  allowedPublicVars?: string[];
  productionIndicators?: string[];
  disabledRules?: string[];
}

export interface ParsedEnvEntry {
  key: string;
  value: string | undefined;
  file: string;
  line: number;
  hasExportPrefix: boolean;
  hasVariableReference: boolean;
}

export interface EnvFileInfo {
  filePath: string;
  relPath: string;
  basename: string;
  kind: 'default' | 'local' | 'development' | 'production' | 'test' | 'example';
  entries: ParsedEnvEntry[];
  duplicates: Array<{ key: string; lines: number[] }>;
}

export interface SourceFallbackUsage {
  key: string;
  fallbackValue: string;
  file: string;
  line: number;
  column: number;
  accessPattern: string;
}

export interface EnvironmentRuleDefinition {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  remediation: string;
  tags: string[];
}
