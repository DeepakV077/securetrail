// src/index.ts — Public API
export { analyze } from './analyzer';
export { parseEnvFile, findEnvFiles, compareEnvAndExample } from './parser/envFileParser';
export { scanSourceFiles, scanFile } from './scanner/sourceScanner';
export { detectFramework, findWorkspaceRoots } from './frameworks/detector';
export { checkGitignore, detectExposedSecrets } from './security';
export { printTableReport } from './reporter/tableReporter';
export { printJsonReport } from './reporter/jsonReporter';
export { printSarifReport, generateSarifReport } from './reporter/sarifReporter';
export type {
  AnalysisResult, EnvVar, EnvUsage, Framework, FrameworkWarning,
  ScanOptions, DuplicateVar, ExampleMismatch, SecurityIssue,
} from './types';

// Unified Core Engine API (v1.1+)
export * from './core';
export * from './scanners/secrets';
export * from './scanners/environment';
export * from './scanners/dependencies';
export * from './scanners/sast';
export * from './risk';
export * from './reporting';
export * from './utils/redaction/redactor';
export * from './utils/filesystem/safeFs';
