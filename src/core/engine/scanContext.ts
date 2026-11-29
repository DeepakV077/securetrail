// src/core/engine/scanContext.ts
// Unified Scanner contract, ScanContext, execution statuses, and ScanReport.

import { SecureTrailConfig } from '../config/defaultConfig';
import { Finding, RawFinding, ScannerCategory } from '../findings/finding';
import { FileDiagnostic, PathResolutionCache } from '../../utils/filesystem/safeFs';
import { Framework } from '../../types';
import { SecretScannerConfig } from '../../scanners/secrets/types';
import { EnvironmentScannerConfig } from '../../scanners/environment/types';
import { DependencyScannerConfig } from '../../scanners/dependencies/types';
import { SastScannerConfig } from '../../scanners/sast/types';
import { RiskAssessmentResult } from '../../risk/types';

export type ScannerStatus = 'success' | 'partial' | 'timedOut' | 'cancelled' | 'failed' | 'skipped';

export interface ScannerDiagnostic {
  level: 'info' | 'warning' | 'error';
  message: string;
  file?: string;
  code?: string;
}

export interface ScannerOutput {
  findings: RawFinding[];
  diagnostics?: ScannerDiagnostic[];
  /** Known secret literals discovered by this scanner to ensure full redaction. */
  knownSecrets?: string[];
  /** True if the scanner completed only part of its work (e.g., some files unreadable). */
  partial?: boolean;
  /** Optional count of files actually analyzed by this scanner. */
  analyzedFilesCount?: number;
  /** Optional count of discovered files skipped as unsupported by this scanner. */
  unsupportedFilesCount?: number;
}

export interface SharedAstCacheEntry {
  ast: unknown;
  lines: string[];
  nodeCount: number;
  maxDepth: number;
  parseErrors: Array<{ line: number; column: number; message: string }>;
  hasMaterialParseErrors: boolean;
}

export interface ScanSharedCache {
  pathCache: PathResolutionCache;
  astCache: Map<string, SharedAstCacheEntry>;
  maxAstCacheEntries: number;
  clear: () => void;
}

export interface ScanContext {
  projectRoot: string;
  config: SecureTrailConfig;
  framework?: Framework;
  files?: string[];
  fileDiagnostics: FileDiagnostic[];
  envFile?: string;
  envExampleFile?: string;
  gitHistory?: boolean;
  offline?: boolean;
  secretConfig?: SecretScannerConfig;
  environmentConfig?: EnvironmentScannerConfig;
  dependenciesConfig?: DependencyScannerConfig;
  sastConfig?: SastScannerConfig;
  /** Optional AbortSignal to cooperatively cancel a scanner when its timeout expires or parent aborts. */
  abortSignal?: AbortSignal;
  /** Monotonic/epoch deadline timestamp (ms) when the scanner timeout expires. */
  deadlineAt?: number;
  /** Optional incremental sink for scanners to report safely-produced findings before completion. */
  onPartialFinding?: (finding: RawFinding) => void;
  /** Bounded per-scan cache for path resolution and read-only AST reuse; cleared on scan completion. */
  sharedCache?: ScanSharedCache;
}

export interface Scanner {
  readonly id: ScannerCategory;
  readonly name: string;
  readonly version: string;
  readonly supportedExtensions: readonly string[];
  scan(context: ScanContext): Promise<ScannerOutput>;
}

export interface ScannerExecutionResult {
  scannerId: ScannerCategory;
  scannerName: string;
  scannerVersion: string;
  status: ScannerStatus;
  durationMs: number;
  findingsCount: number;
  diagnostics: ScannerDiagnostic[];
  error?: string;
}

export interface ScanCoverageSummary {
  discoveredFiles: number;
  analyzedFiles: number;
  unsupportedFiles?: number;
  excludedFiles: number;
  generatedFilesSkipped: number;
  binaryFilesSkipped?: number;
  oversizedFilesSkipped: number;
  readFailures: number;
  excludedDirsMatched?: string[];
  isComplete: boolean;
}

export interface ScanReport {
  secureTrailVersion: string;
  schemaVersion: string;
  timestamp: string;
  projectRoot: string;
  overallStatus: 'success' | 'partial' | 'failed';
  hasFailures: boolean;
  totalDurationMs?: number;
  coverage?: ScanCoverageSummary;
  scanners: ScannerExecutionResult[];
  findings: Finding[];
  fileDiagnostics: FileDiagnostic[];
  riskAssessment?: RiskAssessmentResult;
}
