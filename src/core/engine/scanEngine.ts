// src/core/engine/scanEngine.ts
// Central orchestration engine: coordinates scanners with bounded concurrency,
// per-scanner timeouts, explicit failure recording, normalization, and deduplication.

import * as path from 'path';
import { loadScanConfig } from '../config/configLoader';
import { SecureTrailConfig } from '../config/defaultConfig';
import { ScannerTimeoutError } from '../errors/scanErrors';
import { SecretScannerConfig } from '../../scanners/secrets/types';
import { EnvironmentScannerConfig } from '../../scanners/environment/types';
import { DependencyScannerConfig } from '../../scanners/dependencies/types';
import { SastScannerConfig } from '../../scanners/sast/types';
import { RiskEngine } from '../../risk/riskEngine';
import { RiskConfig } from '../../risk/types';
import { Finding, RawFinding, ScannerCategory } from '../findings/finding';
import { deduplicateFindings, normalizeFinding } from '../findings/normalizer';
import { walkFilesSafe } from '../../utils/filesystem/safeFs';
import { sanitizeErrorMessage } from '../../utils/redaction/redactor';
import {
  ScanContext,
  Scanner,
  ScannerDiagnostic,
  ScannerExecutionResult,
  ScannerOutput,
  ScanReport,
} from './scanContext';
import { ScannerRegistry } from './scannerRegistry';

export const ENGINE_VERSION = '1.1.0';
export const REPORT_SCHEMA_VERSION = '1.0.0';

export interface ScanEngineOptions {
  root: string;
  scanners?: ScannerCategory[];
  configPath?: string;
  configOverrides?: Partial<SecureTrailConfig>;
  envFile?: string;
  envExampleFile?: string;
  gitHistory?: boolean;
  offline?: boolean;
  secretConfig?: SecretScannerConfig;
  environmentConfig?: EnvironmentScannerConfig;
  dependenciesConfig?: DependencyScannerConfig;
  sastConfig?: SastScannerConfig;
  risk?: boolean;
  riskConfig?: Partial<RiskConfig>;
}

async function runWithTimeout<T>(
  promise: Promise<T>,
  scannerId: string,
  timeoutMs: number
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new ScannerTimeoutError(scannerId, timeoutMs));
    }, timeoutMs);
  });

  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export class ScanEngine {
  constructor(private readonly registry: ScannerRegistry) {}

  async run(options: ScanEngineOptions): Promise<ScanReport> {
    const projectRoot = path.resolve(options.root);
    const config = loadScanConfig(projectRoot, {
      configPath: options.configPath,
      overrides: options.configOverrides,
    });

    const requestedIds = options.scanners ?? config.scanners;
    const selectedScanners = this.registry.select(requestedIds);

    // Collect supported extensions across selected scanners
    const extensionSet = new Set<string>();
    let needsAllFiles = false;
    for (const s of selectedScanners) {
      if (s.supportedExtensions.length === 0) {
        needsAllFiles = true;
      } else {
        for (const ext of s.supportedExtensions) extensionSet.add(ext.toLowerCase());
      }
    }

    const walkResult = await walkFilesSafe(projectRoot, {
      excludeDirs: config.excludeDirs,
      extensions: needsAllFiles ? undefined : Array.from(extensionSet),
      followSymlinks: config.followSymlinks,
      maxFileSizeBytes: config.maxFileSizeBytes,
      maxFiles: config.maxFiles,
    });

    const context: ScanContext = {
      projectRoot,
      config,
      files: walkResult.files,
      fileDiagnostics: walkResult.diagnostics,
      envFile: options.envFile,
      envExampleFile: options.envExampleFile,
      gitHistory: options.gitHistory,
      offline: options.offline,
      secretConfig: options.secretConfig,
      environmentConfig: options.environmentConfig,
      dependenciesConfig: options.dependenciesConfig,
      sastConfig: options.sastConfig,
    };

    const scannerResults: ScannerExecutionResult[] = [];
    const allNormalizedFindings: Finding[] = [];

    // Execute scanners with bounded concurrency
    const concurrency = Math.max(1, config.concurrency);
    for (let i = 0; i < selectedScanners.length; i += concurrency) {
      const batch = selectedScanners.slice(i, i + concurrency);
      const batchResults = await Promise.all(
        batch.map((scanner) => this.executeScanner(scanner, context))
      );

      for (const { execResult, rawFindings, knownSecrets } of batchResults) {
        scannerResults.push(execResult);
        for (const raw of rawFindings) {
          allNormalizedFindings.push(normalizeFinding(raw, projectRoot, knownSecrets));
        }
      }
    }

    // Record skipped scanners that were requested but not registered
    for (const reqId of requestedIds) {
      if (!this.registry.has(reqId)) {
        scannerResults.push({
          scannerId: reqId,
          scannerName: reqId,
          scannerVersion: '0.0.0',
          status: 'skipped',
          durationMs: 0,
          findingsCount: 0,
          diagnostics: [
            {
              level: 'warning',
              message: `Scanner "${reqId}" is not registered in this build`,
              code: 'SCANNER_NOT_REGISTERED',
            },
          ],
        });
      }
    }

    const deduplicated = deduplicateFindings(allNormalizedFindings);
    const hasFailed = scannerResults.some((r) => r.status === 'failed');
    const hasPartial =
      scannerResults.some((r) => r.status === 'partial') ||
      walkResult.diagnostics.some(
        (d) => d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' || d.code === 'MAX_FILES_REACHED'
      );

    const overallStatus: 'success' | 'partial' | 'failed' = hasFailed
      ? scannerResults.some((r) => r.status === 'success')
        ? 'partial'
        : 'failed'
      : hasPartial
        ? 'partial'
        : 'success';

    const runRisk = options.risk ?? config.risk?.enabled ?? false;
    const riskAssessment = runRisk
      ? new RiskEngine().assess(deduplicated, {
          ...(config.risk ?? {}),
          ...(options.riskConfig ?? {}),
          enabled: true,
        })
      : undefined;

    return {
      secureTrailVersion: ENGINE_VERSION,
      schemaVersion: REPORT_SCHEMA_VERSION,
      timestamp: new Date().toISOString(),
      projectRoot,
      overallStatus,
      hasFailures: hasFailed,
      scanners: scannerResults,
      findings: deduplicated,
      fileDiagnostics: walkResult.diagnostics,
      ...(riskAssessment ? { riskAssessment } : {}),
    };
  }

  private async executeScanner(
    scanner: Scanner,
    context: ScanContext
  ): Promise<{
    execResult: ScannerExecutionResult;
    rawFindings: RawFinding[];
    knownSecrets: string[];
  }> {
    const start = Date.now();
    try {
      const output: ScannerOutput = await runWithTimeout(
        scanner.scan(context),
        scanner.id,
        context.config.scannerTimeoutMs
      );

      const durationMs = Date.now() - start;
      const diagnostics: ScannerDiagnostic[] = output.diagnostics ?? [];
      const hasFileErrors = context.fileDiagnostics.some(
        (d) => d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR'
      );
      const status = output.partial || hasFileErrors ? 'partial' : 'success';

      return {
        execResult: {
          scannerId: scanner.id,
          scannerName: scanner.name,
          scannerVersion: scanner.version,
          status,
          durationMs,
          findingsCount: output.findings.length,
          diagnostics,
        },
        rawFindings: output.findings,
        knownSecrets: output.knownSecrets ?? [],
      };
    } catch (err) {
      const durationMs = Date.now() - start;
      const safeError = sanitizeErrorMessage(err);
      return {
        execResult: {
          scannerId: scanner.id,
          scannerName: scanner.name,
          scannerVersion: scanner.version,
          status: 'failed',
          durationMs,
          findingsCount: 0,
          diagnostics: [
            {
              level: 'error',
              message: safeError,
              code: err instanceof ScannerTimeoutError ? err.code : 'SCANNER_EXECUTION_ERROR',
            },
          ],
          error: safeError,
        },
        rawFindings: [],
        knownSecrets: [],
      };
    }
  }
}
