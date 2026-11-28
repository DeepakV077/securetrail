// src/core/engine/scanContext.ts
// Unified Scanner contract, ScanContext, execution statuses, and ScanReport.

import { SecureTrailConfig } from '../config/defaultConfig';
import { Finding, RawFinding, ScannerCategory } from '../findings/finding';
import { FileDiagnostic } from '../../utils/filesystem/safeFs';
import { Framework } from '../../types';
import { SecretScannerConfig } from '../../scanners/secrets/types';
import { EnvironmentScannerConfig } from '../../scanners/environment/types';
import { DependencyScannerConfig } from '../../scanners/dependencies/types';
import { SastScannerConfig } from '../../scanners/sast/types';
import { RiskAssessmentResult } from '../../risk/types';

export type ScannerStatus = 'success' | 'partial' | 'failed' | 'skipped';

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

export interface ScanReport {
  secureTrailVersion: string;
  schemaVersion: string;
  timestamp: string;
  projectRoot: string;
  overallStatus: 'success' | 'partial' | 'failed';
  hasFailures: boolean;
  scanners: ScannerExecutionResult[];
  findings: Finding[];
  fileDiagnostics: FileDiagnostic[];
  riskAssessment?: RiskAssessmentResult;
}
