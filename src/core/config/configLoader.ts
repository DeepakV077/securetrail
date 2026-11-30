// src/core/config/configLoader.ts
// Loads .securetrailignore and optional .securetrailrc.json / explicit config file.

import * as fs from 'fs';
import * as path from 'path';
import { SUPPORTED_FRAMEWORKS } from '../../types';
import { readFileSafe, resolveCanonicalPath } from '../../utils/filesystem/safeFs';
import { loadIgnoreList } from '../../utils/projectIgnoreFile';
import { ConfigError } from '../errors/scanErrors';
import { DEFAULT_SCAN_CONFIG, SecureTrailConfig } from './defaultConfig';

export interface LoadConfigOptions {
  configPath?: string;
  ignoreProjectConfig?: boolean;
  overrides?: Partial<SecureTrailConfig>;
}

const CONFIG_FILENAMES = ['.securetrailrc.json', 'securetrail.config.json'];
const VALID_SCANNERS = new Set<string>(['secrets', 'environment', 'dependencies', 'sast']);
const VALID_SEVERITIES = new Set<string>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_CONFIDENCES = new Set<string>(['high', 'medium', 'low']);
const VALID_SAST_LANGUAGES = new Set<string>(['js', 'jsx', 'ts', 'tsx']);
const VALID_SAST_CATEGORIES = new Set<string>([
  'injection', 'xss', 'redirect', 'ssrf', 'path-traversal', 'deserialization', 'crypto', 'config',
]);
const VALID_PRIORITIES = new Set<string>(['p0', 'p1', 'p2', 'p3']);
const UNSAFE_KEYS = new Set<string>(['__proto__', 'prototype', 'constructor']);

const ALLOWED_TOP_LEVEL_KEYS = new Set<string>([
  'scanners',
  'excludeDirs',
  'include',
  'followSymlinks',
  'maxFileSizeBytes',
  'maxFiles',
  'concurrency',
  'scannerTimeoutMs',
  'failOnSeverity',
  'allowlist',
  'environment',
  'dependencies',
  'sast',
  'risk',
]);

const ALLOWED_ENVIRONMENT_KEYS = new Set<string>([
  'enabled',
  'sensitiveVarNames',
  'additionalPublicPrefixes',
  'excludedEnvFiles',
  'requiredVars',
  'frameworkOverride',
  'severityOverrides',
  'allowedPublicVars',
  'productionIndicators',
  'disabledRules',
]);

const ALLOWED_DEPENDENCY_KEYS = new Set<string>([
  'enabled',
  'vulnerabilityLookup',
  'provider',
  'offline',
  'timeoutMs',
  'cacheTtlMs',
  'maxConcurrency',
  'includeDevDependencies',
  'includeOptionalDependencies',
  'includePeerDependencies',
  'licenseAnalysis',
  'allowedLicenses',
  'blockedLicenses',
]);

const ALLOWED_SAST_KEYS = new Set<string>([
  'enabled',
  'languages',
  'maxAstNodes',
  'maxAstDepth',
  'maxAnalysisTimeMsPerFile',
  'maxCallDepth',
  'interprocedural',
  'confidenceThreshold',
  'enabledCategories',
  'disabledRules',
  'severityOverrides',
]);

const ALLOWED_RISK_KEYS = new Set<string>([
  'enabled',
  'scoring',
  'analysis',
  'correlations',
  'attackChains',
  'prioritization',
  'assetRules',
  'minPriority',
]);

function assertNoUnsafeKeys(value: unknown, pathPrefix: string, configPath?: string, depth = 0): void {
  if (depth > 32) throw new ConfigError('Configuration nesting exceeds 32 levels.', configPath);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      assertNoUnsafeKeys(value[i], `${pathPrefix}[${i}]`, configPath, depth + 1);
    }
    return;
  }
  if (value && typeof value === 'object') {
    for (const key of Object.getOwnPropertyNames(value)) {
      if (UNSAFE_KEYS.has(key)) {
        const keyPath = pathPrefix ? `${pathPrefix}.${key}` : key;
        throw new ConfigError(
          `Unsafe configuration key "${keyPath}" is not allowed.`,
          configPath
        );
      }
      const child = (value as Record<string, unknown>)[key];
      const nextPrefix = pathPrefix ? `${pathPrefix}.${key}` : key;
      assertNoUnsafeKeys(child, nextPrefix, configPath, depth + 1);
    }
  }
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  prefix: string,
  configPath?: string
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      const fullPath = prefix ? `${prefix}.${key}` : key;
      throw new ConfigError(`Unknown configuration key "${fullPath}".`, configPath);
    }
  }
}

function assertPlainObject(val: unknown, field: string, configPath?: string): Record<string, unknown> {
  if (typeof val !== 'object' || val === null || Array.isArray(val)) {
    throw new ConfigError(`Invalid "${field}": expected a configuration object.`, configPath);
  }
  return val as Record<string, unknown>;
}

function assertBoolean(val: unknown, field: string, configPath?: string): void {
  if (typeof val !== 'boolean') {
    throw new ConfigError(`Invalid "${field}": expected a boolean.`, configPath);
  }
}

function assertPositiveInt(
  val: unknown,
  field: string,
  min: number,
  max: number,
  configPath?: string
): number {
  if (typeof val !== 'number' || !Number.isFinite(val) || !Number.isInteger(val) || val < min || val > max) {
    throw new ConfigError(
      `Invalid "${field}": expected an integer between ${min} and ${max}, got ${typeof val === 'number' ? val : typeof val}.`,
      configPath
    );
  }
  return val;
}

function assertStringArray(val: unknown, field: string, configPath?: string): string[] {
  if (!Array.isArray(val) || val.some((item) => typeof item !== 'string')) {
    throw new ConfigError(`Invalid "${field}": expected an array of strings.`, configPath);
  }
  return val;
}

function assertSeverityMap(val: unknown, field: string, configPath?: string): void {
  const mapObj = assertPlainObject(val, field, configPath);
  for (const [k, v] of Object.entries(mapObj)) {
    if (typeof v !== 'string' || !VALID_SEVERITIES.has(v)) {
      throw new ConfigError(
        `Invalid "${field}.${k}": expected one of ${Array.from(VALID_SEVERITIES).join(', ')}.`,
        configPath
      );
    }
  }
}

function validateEnvironmentConfig(raw: unknown, configPath?: string): void {
  const env = assertPlainObject(raw, 'environment', configPath);
  assertAllowedKeys(env, ALLOWED_ENVIRONMENT_KEYS, 'environment', configPath);

  if (env.enabled !== undefined) assertBoolean(env.enabled, 'environment.enabled', configPath);
  for (const arrField of [
    'sensitiveVarNames',
    'additionalPublicPrefixes',
    'excludedEnvFiles',
    'requiredVars',
    'allowedPublicVars',
    'productionIndicators',
    'disabledRules',
  ] as const) {
    if (env[arrField] !== undefined) {
      assertStringArray(env[arrField], `environment.${arrField}`, configPath);
    }
  }
  if (env.frameworkOverride !== undefined) {
    if (
      typeof env.frameworkOverride !== 'string' ||
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(env.frameworkOverride)
    ) {
      throw new ConfigError(
        `Invalid "environment.frameworkOverride": expected one of ${SUPPORTED_FRAMEWORKS.join(', ')}.`,
        configPath
      );
    }
  }
  if (env.severityOverrides !== undefined) {
    assertSeverityMap(env.severityOverrides, 'environment.severityOverrides', configPath);
  }
}

function validateDependenciesConfig(raw: unknown, configPath?: string): void {
  const deps = assertPlainObject(raw, 'dependencies', configPath);
  assertAllowedKeys(deps, ALLOWED_DEPENDENCY_KEYS, 'dependencies', configPath);

  for (const boolField of [
    'enabled',
    'vulnerabilityLookup',
    'offline',
    'includeDevDependencies',
    'includeOptionalDependencies',
    'includePeerDependencies',
    'licenseAnalysis',
  ] as const) {
    if (deps[boolField] !== undefined) {
      assertBoolean(deps[boolField], `dependencies.${boolField}`, configPath);
    }
  }
  if (deps.provider !== undefined && deps.provider !== 'osv') {
    throw new ConfigError('Invalid "dependencies.provider": expected "osv".', configPath);
  }
  if (deps.timeoutMs !== undefined) {
    assertPositiveInt(deps.timeoutMs, 'dependencies.timeoutMs', 10, 600_000, configPath);
  }
  if (deps.cacheTtlMs !== undefined) {
    assertPositiveInt(deps.cacheTtlMs, 'dependencies.cacheTtlMs', 0, 86_400_000, configPath);
  }
  if (deps.maxConcurrency !== undefined) {
    assertPositiveInt(deps.maxConcurrency, 'dependencies.maxConcurrency', 1, 32, configPath);
  }
  if (deps.allowedLicenses !== undefined) {
    assertStringArray(deps.allowedLicenses, 'dependencies.allowedLicenses', configPath);
  }
  if (deps.blockedLicenses !== undefined) {
    assertStringArray(deps.blockedLicenses, 'dependencies.blockedLicenses', configPath);
  }
}

function validateSastConfig(raw: unknown, configPath?: string): void {
  const sast = assertPlainObject(raw, 'sast', configPath);
  assertAllowedKeys(sast, ALLOWED_SAST_KEYS, 'sast', configPath);

  if (sast.enabled !== undefined) assertBoolean(sast.enabled, 'sast.enabled', configPath);
  if (sast.interprocedural !== undefined) assertBoolean(sast.interprocedural, 'sast.interprocedural', configPath);
  if (sast.languages !== undefined) {
    const langs = assertStringArray(sast.languages, 'sast.languages', configPath);
    for (const l of langs) {
      if (!VALID_SAST_LANGUAGES.has(l)) {
        throw new ConfigError(`Invalid language "${l}" in "sast.languages".`, configPath);
      }
    }
  }
  if (sast.maxAstNodes !== undefined) {
    assertPositiveInt(sast.maxAstNodes, 'sast.maxAstNodes', 100, 5_000_000, configPath);
  }
  if (sast.maxAstDepth !== undefined) {
    assertPositiveInt(sast.maxAstDepth, 'sast.maxAstDepth', 10, 10_000, configPath);
  }
  if (sast.maxAnalysisTimeMsPerFile !== undefined) {
    assertPositiveInt(sast.maxAnalysisTimeMsPerFile, 'sast.maxAnalysisTimeMsPerFile', 10, 600_000, configPath);
  }
  if (sast.maxCallDepth !== undefined) {
    assertPositiveInt(sast.maxCallDepth, 'sast.maxCallDepth', 1, 50, configPath);
  }
  if (sast.confidenceThreshold !== undefined) {
    if (typeof sast.confidenceThreshold !== 'string' || !VALID_CONFIDENCES.has(sast.confidenceThreshold)) {
      throw new ConfigError('Invalid "sast.confidenceThreshold": expected high, medium, or low.', configPath);
    }
  }
  if (sast.enabledCategories !== undefined) {
    const cats = assertStringArray(sast.enabledCategories, 'sast.enabledCategories', configPath);
    for (const c of cats) {
      if (!VALID_SAST_CATEGORIES.has(c)) {
        throw new ConfigError(`Invalid category "${c}" in "sast.enabledCategories".`, configPath);
      }
    }
  }
  if (sast.disabledRules !== undefined) {
    assertStringArray(sast.disabledRules, 'sast.disabledRules', configPath);
  }
  if (sast.severityOverrides !== undefined) {
    assertSeverityMap(sast.severityOverrides, 'sast.severityOverrides', configPath);
  }
}

function validateRiskConfig(raw: unknown, configPath?: string): void {
  const risk = assertPlainObject(raw, 'risk', configPath);
  assertAllowedKeys(risk, ALLOWED_RISK_KEYS, 'risk', configPath);

  if (risk.enabled !== undefined) assertBoolean(risk.enabled, 'risk.enabled', configPath);
  if (risk.minPriority !== undefined) {
    if (typeof risk.minPriority !== 'string' || !VALID_PRIORITIES.has(risk.minPriority)) {
      throw new ConfigError('Invalid "risk.minPriority": expected p0, p1, p2, or p3.', configPath);
    }
  }
  if (risk.scoring !== undefined) {
    const scoring = assertPlainObject(risk.scoring, 'risk.scoring', configPath);
    assertAllowedKeys(scoring, new Set(['confidenceMultipliers']), 'risk.scoring', configPath);
    if (scoring.confidenceMultipliers !== undefined) {
      const mult = assertPlainObject(scoring.confidenceMultipliers, 'risk.scoring.confidenceMultipliers', configPath);
      assertAllowedKeys(mult, new Set(['high', 'medium', 'low']), 'risk.scoring.confidenceMultipliers', configPath);
      for (const k of ['high', 'medium', 'low'] as const) {
        if (mult[k] !== undefined) {
          const v = mult[k];
          if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 5) {
            throw new ConfigError(
              `Invalid "risk.scoring.confidenceMultipliers.${k}": expected a finite number between 0 and 5.`,
              configPath
            );
          }
        }
      }
    }
  }
  if (risk.analysis !== undefined) {
    const analysis = assertPlainObject(risk.analysis, 'risk.analysis', configPath);
    assertAllowedKeys(
      analysis,
      new Set(['maxFindingsAnalyzed', 'maxAnalysisTimeMs', 'maxCorrelationCandidates']),
      'risk.analysis',
      configPath
    );
    if (analysis.maxFindingsAnalyzed !== undefined) {
      assertPositiveInt(analysis.maxFindingsAnalyzed, 'risk.analysis.maxFindingsAnalyzed', 1, 1_000_000, configPath);
    }
    if (analysis.maxAnalysisTimeMs !== undefined) {
      assertPositiveInt(analysis.maxAnalysisTimeMs, 'risk.analysis.maxAnalysisTimeMs', 10, 600_000, configPath);
    }
    if (analysis.maxCorrelationCandidates !== undefined) {
      assertPositiveInt(analysis.maxCorrelationCandidates, 'risk.analysis.maxCorrelationCandidates', 1, 1_000_000, configPath);
    }
  }
  if (risk.correlations !== undefined) {
    const corr = assertPlainObject(risk.correlations, 'risk.correlations', configPath);
    assertAllowedKeys(corr, new Set(['enabled']), 'risk.correlations', configPath);
    if (corr.enabled !== undefined) assertBoolean(corr.enabled, 'risk.correlations.enabled', configPath);
  }
  if (risk.attackChains !== undefined) {
    const chains = assertPlainObject(risk.attackChains, 'risk.attackChains', configPath);
    assertAllowedKeys(
      chains,
      new Set(['enabled', 'maxGraphDepth', 'maxChains', 'maxGraphNodes', 'maxGraphEdges']),
      'risk.attackChains',
      configPath
    );
    if (chains.enabled !== undefined) assertBoolean(chains.enabled, 'risk.attackChains.enabled', configPath);
    if (chains.maxGraphDepth !== undefined) {
      assertPositiveInt(chains.maxGraphDepth, 'risk.attackChains.maxGraphDepth', 1, 100, configPath);
    }
    if (chains.maxChains !== undefined) {
      assertPositiveInt(chains.maxChains, 'risk.attackChains.maxChains', 1, 100_000, configPath);
    }
    if (chains.maxGraphNodes !== undefined) {
      assertPositiveInt(chains.maxGraphNodes, 'risk.attackChains.maxGraphNodes', 1, 1_000_000, configPath);
    }
    if (chains.maxGraphEdges !== undefined) {
      assertPositiveInt(chains.maxGraphEdges, 'risk.attackChains.maxGraphEdges', 1, 5_000_000, configPath);
    }
  }
  if (risk.prioritization !== undefined) {
    const prio = assertPlainObject(risk.prioritization, 'risk.prioritization', configPath);
    assertAllowedKeys(prio, new Set(['enabled']), 'risk.prioritization', configPath);
    if (prio.enabled !== undefined) assertBoolean(prio.enabled, 'risk.prioritization.enabled', configPath);
  }
  if (risk.assetRules !== undefined && !Array.isArray(risk.assetRules)) {
    throw new ConfigError('Invalid "risk.assetRules": expected an array.', configPath);
  }
}

function validateRawConfigObject(obj: Record<string, unknown>, configPath?: string): void {
  assertNoUnsafeKeys(obj, '', configPath);
  assertAllowedKeys(obj, ALLOWED_TOP_LEVEL_KEYS, '', configPath);

  if (obj.scanners !== undefined) {
    const arr = assertStringArray(obj.scanners, 'scanners', configPath);
    if (arr.length === 0) {
      throw new ConfigError('Invalid "scanners": must contain at least one valid scanner name.', configPath);
    }
    const seen = new Set<string>();
    for (const s of arr) {
      if (!VALID_SCANNERS.has(s)) {
        throw new ConfigError(
          `Unknown scanner "${s}" in "scanners". Valid scanners: ${Array.from(VALID_SCANNERS).join(', ')}.`,
          configPath
        );
      }
      if (seen.has(s)) {
        throw new ConfigError(`Duplicate scanner "${s}" in "scanners".`, configPath);
      }
      seen.add(s);
    }
  }

  if (obj.excludeDirs !== undefined) assertStringArray(obj.excludeDirs, 'excludeDirs', configPath);
  if (obj.include !== undefined) assertStringArray(obj.include, 'include', configPath);
  if (obj.allowlist !== undefined) assertStringArray(obj.allowlist, 'allowlist', configPath);

  if (obj.followSymlinks !== undefined) {
    assertBoolean(obj.followSymlinks, 'followSymlinks', configPath);
  }
  if (obj.maxFileSizeBytes !== undefined) {
    assertPositiveInt(obj.maxFileSizeBytes, 'maxFileSizeBytes', 1, 100 * 1024 * 1024, configPath);
  }
  if (obj.maxFiles !== undefined) {
    assertPositiveInt(obj.maxFiles, 'maxFiles', 1, 1_000_000, configPath);
  }
  if (obj.concurrency !== undefined) {
    assertPositiveInt(obj.concurrency, 'concurrency', 1, 32, configPath);
  }
  if (obj.scannerTimeoutMs !== undefined) {
    assertPositiveInt(obj.scannerTimeoutMs, 'scannerTimeoutMs', 10, 600_000, configPath);
  }
  if (obj.failOnSeverity !== undefined) {
    if (typeof obj.failOnSeverity !== 'string' || !VALID_SEVERITIES.has(obj.failOnSeverity)) {
      throw new ConfigError(
        `Invalid "failOnSeverity": expected one of ${Array.from(VALID_SEVERITIES).join(', ')}.`,
        configPath
      );
    }
  }

  if (obj.environment !== undefined) validateEnvironmentConfig(obj.environment, configPath);
  if (obj.dependencies !== undefined) validateDependenciesConfig(obj.dependencies, configPath);
  if (obj.sast !== undefined) validateSastConfig(obj.sast, configPath);
  if (obj.risk !== undefined) validateRiskConfig(obj.risk, configPath);
}

/**
 * Load SecureTrail configuration for a project root, merging defaults,
 * optional JSON config, .securetrailignore patterns, and CLI/API overrides.
 */
export function loadScanConfig(
  projectRoot: string,
  options: LoadConfigOptions = {}
): SecureTrailConfig {
  const absRoot = path.resolve(projectRoot);
  const ignorePatterns = options.ignoreProjectConfig ? [] : loadIgnoreList(absRoot);

  let fileConfig: Partial<SecureTrailConfig> = {};
  let candidatePath: string | undefined;
  try {
    candidatePath = options.configPath
      ? path.resolve(absRoot, options.configPath)
      : options.ignoreProjectConfig
        ? undefined
        : CONFIG_FILENAMES.map(f => path.join(absRoot, f))
          .find(p => fs.lstatSync(p, { throwIfNoEntry: false }) !== undefined);
  } catch {
    throw new ConfigError('Unable to inspect project configuration.');
  }

  if (candidatePath) {
    if (!fs.existsSync(candidatePath)) {
      throw new ConfigError(`Config file not found: ${candidatePath}`, candidatePath);
    }
    try {
      // An explicitly selected configuration can reside outside the scan root.
      const readPath = options.configPath ? resolveCanonicalPath(candidatePath) : candidatePath;
      const readRoot = options.configPath ? path.dirname(readPath) : absRoot;
      const result = readFileSafe(readPath, readRoot);
      if (!result.ok || result.content === undefined) {
        throw new ConfigError(`Unable to read config file (${result.diagnostic?.code ?? 'READ_ERROR'}).`, candidatePath);
      }
      const parsed = JSON.parse(result.content);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new ConfigError('Config file must contain a JSON object', candidatePath);
      }
      validateRawConfigObject(parsed as Record<string, unknown>, candidatePath);
      fileConfig = parsed as Partial<SecureTrailConfig>;
    } catch (err) {
      if (err instanceof ConfigError) throw err;
      throw new ConfigError(
        'Invalid JSON in config file.',
        candidatePath
      );
    }
  }

  const overrides = options.overrides ?? {};
  validateRawConfigObject(overrides as Record<string, unknown>);

  const mergedExcludes = Array.from(
    new Set([
      ...DEFAULT_SCAN_CONFIG.excludeDirs,
      ...(fileConfig.excludeDirs ?? []),
      ...ignorePatterns,
      ...(overrides.excludeDirs ?? []),
    ])
  );

  const effectiveScanners = overrides.scanners ?? fileConfig.scanners ?? [...DEFAULT_SCAN_CONFIG.scanners];

  return {
    scanners: effectiveScanners,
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
    ...(candidatePath ? { configSource: path.relative(absRoot, candidatePath).replace(/\\/g, '/') || path.basename(candidatePath) } : {}),
    ...(options.ignoreProjectConfig ? { ignoredProjectConfig: true } : {}),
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
        enabled: effectiveScanners.includes('sast'),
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
