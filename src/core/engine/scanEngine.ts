// src/core/engine/scanEngine.ts
// Central orchestration engine: coordinates scanners with bounded concurrency,
// per-scanner timeouts, explicit failure recording, normalization, and deduplication.

import * as fs from 'fs';
import * as path from 'path';
import { loadScanConfig } from '../config/configLoader';
import { SecureTrailConfig } from '../config/defaultConfig';
import { ScannerCancelledError, ScannerTimeoutError, ScanError } from '../errors/scanErrors';
import { SecretScannerConfig } from '../../scanners/secrets/types';
import { EnvironmentScannerConfig } from '../../scanners/environment/types';
import { DependencyScannerConfig } from '../../scanners/dependencies/types';
import { SastScannerConfig } from '../../scanners/sast/types';
import { RiskEngine } from '../../risk/riskEngine';
import { RiskConfig } from '../../risk/types';
import { Finding, RawFinding, ScannerCategory } from '../findings/finding';
import { deduplicateFindings, normalizeFinding } from '../findings/normalizer';
import {
  createPathResolutionCache,
  resolveCanonicalPath,
  walkFilesSafe,
} from '../../utils/filesystem/safeFs';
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
import { FileOutcomeRecord, FileOutcomes, fileIdentity, summarizeFileOutcomes } from './fileCoverage';
import { createSourceAcquisition } from './sourceAcquisition';
import { SECURETRAIL_VERSION } from '../version';

export const ENGINE_VERSION = SECURETRAIL_VERSION;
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
  /** Ignore repository-local .securetrailrc.json / .securetrailignore config. */
  ignoreProjectConfig?: boolean;
  /** Optional parent-level AbortSignal to cancel the entire scan. */
  abortSignal?: AbortSignal;
}

interface CancellableRunResult<T> {
  output: T;
  preservedFindings: RawFinding[];
}

async function runWithCancellationAndTimeout(
  runScanner: (signal: AbortSignal, onPartialFinding: (f: RawFinding) => void) => Promise<ScannerOutput>,
  scannerId: string,
  timeoutMs: number,
  parentSignal?: AbortSignal
): Promise<CancellableRunResult<ScannerOutput>> {
  if (parentSignal?.aborted) {
    throw new ScannerCancelledError(scannerId, 'parent scan aborted before scanner start');
  }

  const controller = new AbortController();
  const incrementalFindings: RawFinding[] = [];
  let finalized = false;
  let timer: NodeJS.Timeout | undefined;
  let onParentAbort: (() => void) | undefined;

  const scannerPromise = Promise.resolve().then(() =>
    runScanner(controller.signal, (finding: RawFinding) => {
      if (finalized || controller.signal.aborted) return;
      incrementalFindings.push(finding);
    })
  );
  // Prevent unhandled rejection if the underlying scanner rejects after timeout/cancellation
  scannerPromise.catch(() => { });

  const cancellationPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      if (finalized) return;
      finalized = true;
      const err = new ScannerTimeoutError(scannerId, timeoutMs);
      controller.abort(err);
      reject(err);
    }, timeoutMs);

    if (parentSignal) {
      onParentAbort = () => {
        if (finalized) return;
        finalized = true;
        const err = new ScannerCancelledError(scannerId, 'parent scan aborted');
        controller.abort(err);
        reject(err);
      };
      parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }
  });

  try {
    const output = await Promise.race([scannerPromise, cancellationPromise]);
    finalized = true;
    return { output, preservedFindings: [] };
  } catch (err) {
    finalized = true;
    const preserved =
      err instanceof ScannerTimeoutError || err instanceof ScannerCancelledError
        ? [...incrementalFindings]
        : [];
    if (err instanceof ScannerTimeoutError || err instanceof ScannerCancelledError) {
      // Attach preserved findings to a wrapper or throw with preserved findings
      (err as Error & { preservedFindings?: RawFinding[] }).preservedFindings = preserved;
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
    if (parentSignal && onParentAbort) {
      parentSignal.removeEventListener('abort', onParentAbort);
    }
  }
}

export class ScanEngine {
  constructor(private readonly registry: ScannerRegistry) { }

  async run(options: ScanEngineOptions): Promise<ScanReport> {
    const scanStart = performance.now();
    if (options.root.trim() === '') {
      throw new ScanError('INVALID_ROOT', 'Scan root path cannot be empty.');
    }
    const resolvedRoot = path.resolve(options.root);
    let rootStat: fs.Stats;
    try {
      rootStat = fs.statSync(resolvedRoot);
    } catch (err) {
      throw new ScanError(
        'INVALID_ROOT',
        `Scan root "${options.root}" does not exist or cannot be accessed: ${(err as Error).message}`
      );
    }
    if (!rootStat.isDirectory()) {
      throw new ScanError('INVALID_ROOT', `Scan root "${options.root}" is not a directory.`);
    }
    const projectRoot = resolveCanonicalPath(resolvedRoot);
    const config = loadScanConfig(projectRoot, {
      configPath: options.configPath,
      ignoreProjectConfig: options.ignoreProjectConfig,
      overrides: {
        ...(options.configOverrides ?? {}),
        ...(options.scanners ? { scanners: options.scanners } : {}),
      },
    });

    const requestedIds = options.scanners ?? config.scanners;
    const rawSelected = this.registry.select(requestedIds);
    // Schedule fast/I/O scanners before CPU-heavy AST scanners so secrets/dependencies
    // are never starved by synchronous Babel AST traversals on large repositories.
    const SCANNER_SCHEDULE_ORDER: Record<string, number> = {
      secrets: 0,
      dependencies: 1,
      environment: 2,
      sast: 3,
    };
    const selectedScanners = [...rawSelected].sort(
      (a, b) => (SCANNER_SCHEDULE_ORDER[a.id] ?? 9) - (SCANNER_SCHEDULE_ORDER[b.id] ?? 9)
    );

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
      include: config.include,
      followSymlinks: config.followSymlinks,
      maxFileSizeBytes: config.maxFileSizeBytes,
      maxFiles: config.maxFiles,
      abortSignal: options.abortSignal,
      collectFileOutcomes: true,
    });

    const sharedCache = {
      pathCache: createPathResolutionCache(),
      astCache: new Map<string, import('./scanContext').SharedAstCacheEntry>(),
      maxAstCacheEntries: 256,
      clear() {
        this.pathCache.rootRealpaths.clear();
        this.pathCache.dirRealpaths.clear();
        this.astCache.clear();
      },
    };

    const context: ScanContext = {
      projectRoot,
      config,
      files: walkResult.files,
      unsupportedFiles: walkResult.unsupportedFiles,
      fileDiagnostics: walkResult.diagnostics,
      envFile: options.envFile,
      envExampleFile: options.envExampleFile,
      gitHistory: options.gitHistory,
      offline: options.offline,
      secretConfig: options.secretConfig,
      environmentConfig: options.environmentConfig,
      dependenciesConfig: options.dependenciesConfig,
      sastConfig: options.sastConfig,
      abortSignal: options.abortSignal,
      sharedCache,
    };

    const scannerResults: ScannerExecutionResult[] = [];
    const allNormalizedFindings: Finding[] = [];
    const analyzedCountByScanner = new Map<string, number>();
    const outcomesByScanner = new Map<string, FileOutcomes>();

    // Execute scanners with bounded concurrency.
    // On larger repositories (>= 200 files), run fast non-AST scanners (secrets, dependencies)
    // before CPU-heavy AST scanners (environment, sast) so synchronous Babel parsing cannot starve secrets.
    const concurrency = Math.max(1, config.concurrency);
    const scannerBatches: Scanner[][] = [];
    if (walkResult.files.length >= 200 && selectedScanners.length > 2) {
      const fastScanners = selectedScanners.filter((s) => s.id === 'secrets' || s.id === 'dependencies');
      const astScanners = selectedScanners.filter((s) => s.id !== 'secrets' && s.id !== 'dependencies');
      for (let i = 0; i < fastScanners.length; i += concurrency) {
        scannerBatches.push(fastScanners.slice(i, i + concurrency));
      }
      for (let i = 0; i < astScanners.length; i += concurrency) {
        scannerBatches.push(astScanners.slice(i, i + concurrency));
      }
    } else {
      for (let i = 0; i < selectedScanners.length; i += concurrency) {
        scannerBatches.push(selectedScanners.slice(i, i + concurrency));
      }
    }

    try {
      for (const batch of scannerBatches) {
        const acquisition = batch.some(scanner => scanner.id === 'environment') &&
          batch.some(scanner => scanner.id === 'sast')
          ? createSourceAcquisition(sharedCache.pathCache)
          : undefined;
        const batchContext = acquisition ? { ...context, acquireSource: acquisition.acquire } : context;
        const batchResults = await Promise.all(
          batch.map((scanner) => this.executeScanner(scanner, batchContext))
        ).finally(() => acquisition?.close());

        for (const { execResult, rawFindings, knownSecrets, analyzedFilesCount, fileOutcomes } of batchResults) {
          scannerResults.push(execResult);
          if (fileOutcomes) outcomesByScanner.set(execResult.scannerId, fileOutcomes);
          if (analyzedFilesCount !== undefined) {
            analyzedCountByScanner.set(execResult.scannerId, analyzedFilesCount);
          }
          for (const raw of rawFindings) {
            allNormalizedFindings.push(normalizeFinding(raw, projectRoot, knownSecrets));
          }
        }
      }
    } finally {
      sharedCache.clear();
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
    const hasFailed = scannerResults.some(
      (r) => r.status === 'failed' || r.status === 'timedOut' || r.status === 'cancelled'
    );
    const hasIncompleteScanner = scannerResults.some(
      (r) => r.status === 'partial' || r.status === 'timedOut' || r.status === 'cancelled'
    );
    const hasPartial =
      hasIncompleteScanner ||
      walkResult.diagnostics.some(
        (d) =>
          d.code === 'PERMISSION_DENIED' ||
          d.code === 'READ_ERROR' ||
          d.code === 'PATH_OUTSIDE_ROOT' ||
          d.code === 'MAX_FILES_REACHED' ||
          d.code === 'FILE_TOO_LARGE'
      );
    const hasAnyUsefulOutput = scannerResults.some(
      (r) => r.status === 'success' || r.status === 'partial'
    );

    const overallStatus: 'success' | 'partial' | 'failed' = hasFailed
      ? hasAnyUsefulOutput
        ? 'partial'
        : 'failed'
      : hasPartial
        ? 'partial'
        : 'success';

    const generatedFilesSkipped = walkResult.skippedGeneratedFiles ?? 0;
    const binaryFilesSkipped = walkResult.binaryFilesSkipped ?? 0;
    const excludedFiles = walkResult.excludedFilesCount ?? 0;
    const oversizedFilesSkipped = walkResult.oversizedFilesSkipped ?? 0;
    const readFailures = walkResult.readFailures ?? 0;
    const excludedDirsMatched = walkResult.excludedDirsMatched ?? [];
    const walkUnsupportedCount = walkResult.unsupportedFiles?.length ?? 0;

    const scannerCoverageMap: Record<string, import('./scanContext').ScannerCoverageSummary> = {};
    let totalTimedOutFiles = 0;
    let totalCancelledFiles = 0;
    let maxUnsupportedByScanner = 0;

    for (const r of scannerResults) {
      if (r.coverage) {
        scannerCoverageMap[r.scannerId] = r.coverage;
        totalTimedOutFiles += r.coverage.timedOutFiles ?? 0;
        totalCancelledFiles += r.coverage.cancelledFiles ?? 0;
        maxUnsupportedByScanner = Math.max(maxUnsupportedByScanner, r.coverage.unsupportedFiles);
      }
    }

    const maxScannerAnalyzed = scannerResults.reduce(
      (max, r) => Math.max(max, r.coverage?.analyzedFiles ?? analyzedCountByScanner.get(r.scannerId) ?? 0),
      0
    );
    const analyzedFiles =
      analyzedCountByScanner.size > 0 && !needsAllFiles
        ? walkResult.files.length
        : analyzedCountByScanner.size > 0
          ? Math.min(walkResult.files.length, maxScannerAnalyzed)
          : walkResult.files.length;
    const unsupportedFiles = Math.max(
      walkUnsupportedCount,
      maxUnsupportedByScanner,
      Math.max(0, walkResult.files.length - analyzedFiles)
    );
    const allScannersComplete = scannerResults.every(
      (r) => r.status === 'success' && (r.coverage ? r.coverage.isComplete : true)
    );
    let exactOutcomes: ReturnType<typeof summarizeFileOutcomes> | undefined;
    if (scannerResults.length > 0 && scannerResults.every(r => outcomesByScanner.has(r.scannerId))) {
      const discovery = walkResult.fileOutcomes ?? new Map<string, FileOutcomeRecord>();
      const observed = new Set([...outcomesByScanner.values()].flatMap(outcomes => [...outcomes.keys()]));
      for (const file of walkResult.unsupportedFiles ?? []) {
        const id = fileIdentity(projectRoot, file);
        if (!observed.has(id)) discovery.set(id, { outcome: 'unsupported', reason: 'UNSUPPORTED_FILE_TYPE' });
      }
      for (const file of walkResult.files) {
        const id = fileIdentity(projectRoot, file);
        if (!observed.has(id)) discovery.set(id, { outcome: 'skipped', reason: 'NO_ELIGIBLE_SCANNER', eligible: false });
      }
      exactOutcomes = summarizeFileOutcomes([discovery, ...outcomesByScanner.values()]);
    }
    const coverage = {
      discoveredFiles:
        walkResult.files.length +
        walkUnsupportedCount +
        excludedFiles +
        generatedFilesSkipped +
        binaryFilesSkipped +
        oversizedFilesSkipped +
        readFailures,
      analyzedFiles,
      ...(unsupportedFiles > 0 ? { unsupportedFiles } : {}),
      excludedFiles,
      generatedFilesSkipped,
      binaryFilesSkipped,
      oversizedFilesSkipped,
      readFailures,
      ...(totalTimedOutFiles > 0 ? { timedOutFiles: totalTimedOutFiles } : {}),
      ...(totalCancelledFiles > 0 ? { cancelledFiles: totalCancelledFiles } : {}),
      ...(excludedDirsMatched.length > 0 ? { excludedDirsMatched } : {}),
      ...(Object.keys(scannerCoverageMap).length > 0 ? { scanners: scannerCoverageMap } : {}),
      isComplete: overallStatus === 'success' && allScannersComplete,
      ...(exactOutcomes ? {
        fileOutcomes: exactOutcomes,
        discoveredFiles: exactOutcomes.observedFiles,
        analyzedFiles: exactOutcomes.analyzedFiles,
        unsupportedFiles: exactOutcomes.unsupportedFiles,
        excludedFiles: exactOutcomes.excludedFiles,
        timedOutFiles: exactOutcomes.timedOutFiles,
        cancelledFiles: exactOutcomes.cancelledFiles,
      } : {}),
    };

    const runRisk = options.risk ?? config.risk?.enabled ?? false;
    const riskAssessment = runRisk
      ? new RiskEngine().assess(
        deduplicated,
        {
          ...(config.risk ?? {}),
          ...(options.riskConfig ?? {}),
          enabled: true,
        },
        {
          overallStatus,
          scanners: scannerResults,
          fileDiagnostics: walkResult.diagnostics,
        }
      )
      : undefined;

    return {
      secureTrailVersion: ENGINE_VERSION,
      schemaVersion: REPORT_SCHEMA_VERSION,
      timestamp: new Date().toISOString(),
      projectRoot,
      overallStatus,
      hasFailures: hasFailed,
      totalDurationMs: Math.round(performance.now() - scanStart),
      coverage,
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
    analyzedFilesCount?: number;
    fileOutcomes?: FileOutcomes;
  }> {
    const start = Date.now();
    let snapshotFileOutcomes: Parameters<NonNullable<ScanContext['registerFileOutcomes']>>[0] | undefined;
    const deadlineAt = start + context.config.scannerTimeoutMs;
    try {
      const { output } = await runWithCancellationAndTimeout(
        (signal, onPartialFinding) =>
          scanner.scan({
            ...context,
            abortSignal: signal,
            deadlineAt,
            onPartialFinding,
            registerFileOutcomes: snapshot => { snapshotFileOutcomes = snapshot; },
          }),
        scanner.id,
        context.config.scannerTimeoutMs,
        context.abortSignal
      );

      const durationMs = Date.now() - start;
      const diagnostics: ScannerDiagnostic[] = output.diagnostics ?? [];
      const hasFileErrors = context.fileDiagnostics.some(
        (d) => d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' || d.code === 'FILE_TOO_LARGE'
      );
      const hitDeadline =
        Boolean(output.partial) &&
        (Date.now() >= deadlineAt || diagnostics.some((d) => d.code === 'SCANNER_TIMEOUT'));
      const fileOutcomes = output.fileOutcomes ? summarizeFileOutcomes([output.fileOutcomes]) : undefined;
      const wasCancelled = Boolean(context.abortSignal?.aborted);
      const status = wasCancelled
        ? 'cancelled'
        : hitDeadline
          ? 'timedOut'
          : output.partial || hasFileErrors || diagnostics.some(d => d.code?.endsWith('_SCANNER_DISABLED')) || Boolean(fileOutcomes && (
              fileOutcomes.partiallyAnalyzedFiles || fileOutcomes.failedFiles || fileOutcomes.timedOutFiles ||
              fileOutcomes.cancelledFiles || fileOutcomes.unsupportedFiles || fileOutcomes.skippedFiles
            ))
            ? 'partial'
            : 'success';

      const scannerEligible = fileOutcomes?.eligibleFiles ?? output.eligibleFilesCount ?? output.analyzedFilesCount ?? 0;
      const scannerAnalyzed = fileOutcomes?.analyzedFiles ?? output.analyzedFilesCount ?? scannerEligible;
      const scannerUnsupported = output.unsupportedFilesCount ?? fileOutcomes?.unsupportedFiles ?? 0;
      const scannerTimedOut = fileOutcomes?.timedOutFiles ?? output.timedOutFilesCount ?? 0;
      const scannerCancelled = fileOutcomes?.cancelledFiles ?? output.cancelledFilesCount ?? 0;
      const scannerComplete =
        status === 'success' &&
        scannerTimedOut === 0 &&
        scannerCancelled === 0 &&
        scannerUnsupported === 0 &&
        !(scannerEligible > 0 && scannerAnalyzed === 0);

      return {
        execResult: {
          scannerId: scanner.id,
          scannerName: scanner.name,
          scannerVersion: scanner.version,
          status,
          durationMs,
          findingsCount: output.findings.length,
          diagnostics,
          coverage: {
            eligibleFiles: scannerEligible,
            analyzedFiles: scannerAnalyzed,
            unsupportedFiles: scannerUnsupported,
            ...(scannerTimedOut > 0 ? { timedOutFiles: scannerTimedOut } : {}),
            ...(scannerCancelled > 0 ? { cancelledFiles: scannerCancelled } : {}),
            isComplete: scannerComplete,
            ...(fileOutcomes ? { fileOutcomes } : {}),
          },
          ...(hitDeadline
            ? { error: `Scanner "${scanner.id}" timed out after ${context.config.scannerTimeoutMs}ms` }
            : wasCancelled
              ? { error: `Scanner "${scanner.id}" was cancelled` }
              : {}),
        },
        rawFindings: output.findings,
        knownSecrets: output.knownSecrets ?? [],
        analyzedFilesCount: output.analyzedFilesCount,
        fileOutcomes: output.fileOutcomes,
      };
    } catch (err) {
      const durationMs = Date.now() - start;
      const safeError = sanitizeErrorMessage(err);
      const isTimeout = err instanceof ScannerTimeoutError;
      const isCancelled = err instanceof ScannerCancelledError;
      const preservedFindings =
        isTimeout || isCancelled
          ? ((err as Error & { preservedFindings?: RawFinding[] }).preservedFindings ?? [])
          : [];

      const status = isTimeout ? 'timedOut' : isCancelled ? 'cancelled' : 'failed';
      const interruptedOutcomes = snapshotFileOutcomes?.(status);
      const fileOutcomes = interruptedOutcomes ? summarizeFileOutcomes([interruptedOutcomes]) : undefined;
      const diagCode = isTimeout
        ? err.code
        : isCancelled
          ? err.code
          : 'SCANNER_EXECUTION_ERROR';
      const diagMessage =
        preservedFindings.length > 0
          ? `${safeError}; preserved ${preservedFindings.length} finding(s) collected before ${isTimeout ? 'timeout' : 'cancellation'} (coverage incomplete)`
          : safeError;

      return {
        execResult: {
          scannerId: scanner.id,
          scannerName: scanner.name,
          scannerVersion: scanner.version,
          status,
          durationMs,
          findingsCount: preservedFindings.length,
          diagnostics: [
            {
              level: isCancelled ? 'warning' : 'error',
              message: diagMessage,
              code: diagCode,
            },
          ],
          error: safeError,
          ...(fileOutcomes ? { coverage: {
            eligibleFiles: fileOutcomes.eligibleFiles,
            analyzedFiles: fileOutcomes.analyzedFiles,
            unsupportedFiles: fileOutcomes.unsupportedFiles,
            timedOutFiles: fileOutcomes.timedOutFiles,
            cancelledFiles: fileOutcomes.cancelledFiles,
            isComplete: false,
            fileOutcomes,
          } } : {}),
        },
        rawFindings: preservedFindings,
        fileOutcomes: interruptedOutcomes,
        knownSecrets: [],
      };
    }
  }
}
