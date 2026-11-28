// src/core/config/configLoader.ts
// Loads .securetrailignore and optional .securetrailrc.json / explicit config file.

import * as fs from 'fs';
import * as path from 'path';
import { loadIgnoreList } from '../../utils/ignoreConfig';
import { ConfigError } from '../errors/scanErrors';
import { DEFAULT_SCAN_CONFIG, SecureTrailConfig } from './defaultConfig';

export interface LoadConfigOptions {
  configPath?: string;
  overrides?: Partial<SecureTrailConfig>;
}

const CONFIG_FILENAMES = ['.securetrailrc.json', 'securetrail.config.json'];

/**
 * Load SecureTrail configuration for a project root, merging defaults,
 * optional JSON config, .securetrailignore patterns, and CLI/API overrides.
 */
export function loadScanConfig(
  projectRoot: string,
  options: LoadConfigOptions = {}
): SecureTrailConfig {
  const absRoot = path.resolve(projectRoot);
  const ignorePatterns = loadIgnoreList(absRoot);

  let fileConfig: Partial<SecureTrailConfig> = {};
  const candidatePath = options.configPath
    ? path.resolve(absRoot, options.configPath)
    : CONFIG_FILENAMES.map((f) => path.join(absRoot, f)).find((p) => fs.existsSync(p));

  if (candidatePath) {
    if (!fs.existsSync(candidatePath)) {
      throw new ConfigError(`Config file not found: ${candidatePath}`, candidatePath);
    }
    try {
      const raw = fs.readFileSync(candidatePath, 'utf-8');
      const parsed = JSON.parse(raw);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new ConfigError('Config file must contain a JSON object', candidatePath);
      }
      fileConfig = parsed as Partial<SecureTrailConfig>;
    } catch (err) {
      if (err instanceof ConfigError) throw err;
      throw new ConfigError(
        `Invalid JSON in config file: ${(err as Error).message}`,
        candidatePath
      );
    }
  }

  const overrides = options.overrides ?? {};

  const mergedExcludes = Array.from(
    new Set([
      ...DEFAULT_SCAN_CONFIG.excludeDirs,
      ...(fileConfig.excludeDirs ?? []),
      ...ignorePatterns,
      ...(overrides.excludeDirs ?? []),
    ])
  );

  return {
    scanners: overrides.scanners ?? fileConfig.scanners ?? [...DEFAULT_SCAN_CONFIG.scanners],
    excludeDirs: mergedExcludes,
    include: overrides.include ?? fileConfig.include,
    followSymlinks:
      overrides.followSymlinks ?? fileConfig.followSymlinks ?? DEFAULT_SCAN_CONFIG.followSymlinks,
    maxFileSizeBytes:
      overrides.maxFileSizeBytes ??
      fileConfig.maxFileSizeBytes ??
      DEFAULT_SCAN_CONFIG.maxFileSizeBytes,
    maxFiles: overrides.maxFiles ?? fileConfig.maxFiles ?? DEFAULT_SCAN_CONFIG.maxFiles,
    concurrency:
      overrides.concurrency ?? fileConfig.concurrency ?? DEFAULT_SCAN_CONFIG.concurrency,
    scannerTimeoutMs:
      overrides.scannerTimeoutMs ??
      fileConfig.scannerTimeoutMs ??
      DEFAULT_SCAN_CONFIG.scannerTimeoutMs,
    failOnSeverity: overrides.failOnSeverity ?? fileConfig.failOnSeverity,
    allowlist: Array.from(
      new Set([...(fileConfig.allowlist ?? []), ...(overrides.allowlist ?? [])])
    ),
    environment: {
      ...(fileConfig.environment ?? {}),
      ...(overrides.environment ?? {}),
    },
    dependencies: (() => {
      const merged = {
        enabled: true,
        vulnerabilityLookup: true,
        provider: 'osv' as const,
        offline: false,
        timeoutMs: 10_000,
        cacheTtlMs: 3_600_000,
        maxConcurrency: 5,
        includeDevDependencies: true,
        includeOptionalDependencies: true,
        includePeerDependencies: true,
        licenseAnalysis: false,
        ...(fileConfig.dependencies ?? {}),
        ...(overrides.dependencies ?? {}),
      };
      if (merged.timeoutMs !== undefined) {
        if (typeof merged.timeoutMs !== 'number' || merged.timeoutMs < 100 || merged.timeoutMs > 60_000) {
          throw new ConfigError('dependencies.timeoutMs must be between 100 and 60000 ms', candidatePath);
        }
      }
      if (merged.maxConcurrency !== undefined) {
        if (typeof merged.maxConcurrency !== 'number' || merged.maxConcurrency < 1 || merged.maxConcurrency > 20) {
          throw new ConfigError('dependencies.maxConcurrency must be between 1 and 20', candidatePath);
        }
      }
      return merged;
    })(),
    sast: (() => {
      const merged = {
        enabled: true,
        maxAstNodes: 50_000,
        maxAstDepth: 120,
        maxAnalysisTimeMsPerFile: 2_000,
        maxCallDepth: 3,
        interprocedural: true,
        confidenceThreshold: 'low' as const,
        ...(fileConfig.sast ?? {}),
        ...(overrides.sast ?? {}),
      };
      if (merged.maxAstNodes < 100 || merged.maxAstNodes > 500_000) {
        throw new ConfigError('sast.maxAstNodes must be between 100 and 500000', candidatePath);
      }
      if (merged.maxCallDepth < 0 || merged.maxCallDepth > 10) {
        throw new ConfigError('sast.maxCallDepth must be between 0 and 10', candidatePath);
      }
      return merged;
    })(),
    risk: (() => {
      const merged = {
        enabled: false,
        ...(fileConfig.risk ?? {}),
        ...(overrides.risk ?? {}),
      };
      if (merged.minPriority !== undefined && !['P0', 'P1', 'P2', 'P3', 'P4'].includes(merged.minPriority)) {
        throw new ConfigError('risk.minPriority must be one of P0, P1, P2, P3, P4', candidatePath);
      }
      if (merged.analysis?.maxFindingsAnalyzed !== undefined) {
        const m = merged.analysis.maxFindingsAnalyzed;
        if (typeof m !== 'number' || m < 1 || m > 100_000) {
          throw new ConfigError('risk.analysis.maxFindingsAnalyzed must be between 1 and 100000', candidatePath);
        }
      }
      if (merged.attackChains?.maxGraphDepth !== undefined) {
        const d = merged.attackChains.maxGraphDepth;
        if (typeof d !== 'number' || d < 1 || d > 10) {
          throw new ConfigError('risk.attackChains.maxGraphDepth must be between 1 and 10', candidatePath);
        }
      }
      return merged;
    })(),
  };
}
