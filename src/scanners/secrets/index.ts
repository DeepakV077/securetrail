// src/scanners/secrets/index.ts
export { SecretScanner } from './scanner';
export { SECRET_RULES, SECRET_RULE_MAP, toRuleMetadataList } from './rules/secretRules';
export { calculateShannonEntropy } from './detectors/entropyDetector';
export { scanGitHistory } from './detectors/gitHistoryScanner';
export type {
  SecretRuleDefinition,
  CustomSecretRule,
  SecretScannerConfig,
  ContextSignals,
  RawSecretMatch,
} from './types';
