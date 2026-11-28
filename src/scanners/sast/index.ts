// src/scanners/sast/index.ts
export { SastScanner } from './scanner';
export { SAST_RULES, SAST_RULE_MAP, toSastRuleMetadataList } from './rules/sastRules';
export { parseSastFile, detectSastLanguage } from './parser/astParser';
export { TaintTracker } from './analysis/taintTracker';
export { identifyTaintSource } from './analysis/sources';
export { evaluateCallSanitizer } from './analysis/sanitizers';
export type {
  SastLanguage,
  SastAnalysisMode,
  SastCategory,
  TaintLabel,
  SanitizerDecision,
  TaintInfo,
  FunctionSummary,
  ParseErrorInfo,
  ParsedSastFile,
  SastRuleDefinition,
  SastScannerConfig,
} from './types';
