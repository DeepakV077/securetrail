// src/scanners/environment/index.ts
export { EnvironmentScanner } from './scanner';
export { ENVIRONMENT_RULES, ENVIRONMENT_RULE_MAP, toEnvironmentRuleMetadataList } from './rules/environmentRules';
export { parseEnvContent, classifyEnvFileKind } from './utils/envFileResolver';
export { detectFallbackUsages } from './analyzers/variableUsageAnalyzer';
export { isSensitiveVarName } from './utils/valueClassifier';
export type {
  EnvironmentScannerConfig,
  ParsedEnvEntry,
  EnvFileInfo,
  SourceFallbackUsage,
  EnvironmentRuleDefinition,
} from './types';
