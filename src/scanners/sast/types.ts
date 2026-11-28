// src/scanners/sast/types.ts
// Types for Milestone 5 Static Application Security Testing (SAST).

import * as t from '@babel/types';
import { Confidence, Severity } from '../../core/findings/finding';

export type SastLanguage = 'js' | 'jsx' | 'ts' | 'tsx';
export type SastAnalysisMode = 'taint' | 'contextual' | 'structural';
export type SastCategory =
  | 'injection'
  | 'xss'
  | 'redirect'
  | 'ssrf'
  | 'path-traversal'
  | 'deserialization'
  | 'crypto'
  | 'config';

export type TaintLabel = 'http-input' | 'dom-input' | 'external-data' | 'env-input';

export interface SanitizerDecision {
  name: string;
  context: SastCategory | 'general';
  sufficient: boolean;
  reason: string;
}

export interface TaintInfo {
  tainted: boolean;
  labels: TaintLabel[];
  sourceName: string;
  sourceLine: number;
  propagationPath: string[];
  sanitizer?: SanitizerDecision;
}

export interface FunctionSummary {
  name: string;
  paramCount: number;
  /** Parameter indices whose taint propagates to the return value */
  taintedParamToReturn: number[];
  /** True if the function directly returns a taint source regardless of args */
  returnsSource: TaintInfo | null;
}

export interface ParseErrorInfo {
  line: number;
  column: number;
  message: string;
}

export interface ParsedSastFile {
  filePath: string;
  relPath: string;
  language: SastLanguage;
  code: string;
  lines: string[];
  ast: t.File | null;
  nodeCount: number;
  maxDepth: number;
  parseErrors: ParseErrorInfo[];
  hasMaterialParseErrors: boolean;
  abortedByBudget?: string;
}

export interface SastRuleDefinition {
  id: string;
  name: string;
  category: SastCategory;
  analysisMode: SastAnalysisMode;
  defaultSeverity: Severity;
  defaultConfidence: Confidence;
  description: string;
  remediation: string;
  tags: string[];
}

export interface SastScannerConfig {
  /** Opt-in by default (false) for initial release */
  enabled?: boolean;
  languages?: SastLanguage[];
  maxAstNodes?: number;
  maxAstDepth?: number;
  maxAnalysisTimeMsPerFile?: number;
  maxCallDepth?: number;
  interprocedural?: boolean;
  confidenceThreshold?: Confidence;
  enabledCategories?: SastCategory[];
  disabledRules?: string[];
  severityOverrides?: Record<string, Severity>;
}
