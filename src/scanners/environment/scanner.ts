// src/scanners/environment/scanner.ts
// First-class Environment Security Service implementing the core Scanner contract.

import * as path from 'path';
import { FileOutcome, FileOutcomeRecord, fileIdentity, recordFileOutcome } from '../../core/engine/fileCoverage';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../core/version';
import { RawFinding } from '../../core/findings/finding';
import { discoverProjects } from '../../core/workspace/projectDiscovery';
import { detectFramework } from '../../frameworks/detector';
import { walkFilesSafe } from '../../utils/filesystem/safeFs';
import { analyzeConfiguration } from './analyzers/configurationAnalyzer';
import { analyzeEnvExposure } from './analyzers/exposureAnalyzer';
import { analyzeFrameworkExposure } from './analyzers/frameworkAnalyzer';
import { analyzeVariableUsage } from './analyzers/variableUsageAnalyzer';
import { EnvironmentScannerConfig } from './types';
import { discoverAndParseEnvFiles } from './utils/envFileResolver';
import { isSensitiveVarName } from './utils/valueClassifier';

export class EnvironmentScanner implements Scanner {
  public readonly id = 'environment' as const;
  public readonly name = 'Environment Security Scanner';
  public readonly version = SECURETRAIL_VERSION;
  // Empty so ScanEngine walks .env* files alongside JS/TS source files
  public readonly supportedExtensions: readonly string[] = [];

  constructor(private readonly defaultConfig: EnvironmentScannerConfig = {}) { }

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const cfg: EnvironmentScannerConfig = {
      ...this.defaultConfig,
      ...(context.config.environment ?? {}),
      ...(context.environmentConfig ?? {}),
    };

    if (cfg.enabled === false) {
      return {
        findings: [],
        diagnostics: [
          {
            level: 'info',
            code: 'ENV_SCANNER_DISABLED',
            message: 'Environment scanner disabled by configuration.',
          },
        ],
      };
    }

    const diagnostics: ScannerDiagnostic[] = [];
    const fileOutcomes = new Map<string, FileOutcomeRecord>();
    const recordOutcome = (file: string, outcome: FileOutcome, reason?: string): void =>
      recordFileOutcome(fileOutcomes, context.projectRoot, file, outcome, reason);
    let partial = false;

    let files = context.files;
    if (!files) {
      const walk = await walkFilesSafe(context.projectRoot, {
        excludeDirs: context.config.excludeDirs,
        followSymlinks: context.config.followSymlinks,
        maxFileSizeBytes: context.config.maxFileSizeBytes,
        maxFiles: context.config.maxFiles,
      });
      files = walk.files;
      for (const d of walk.diagnostics) {
        diagnostics.push({
          level: d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' ? 'error' : 'warning',
          message: d.message,
          file: d.file,
          code: d.code,
        });
        if (d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' || d.code === 'MAX_FILES_REACHED') {
          partial = true;
        }
      }
    }

    const eligibleFiles = files.filter(file => path.basename(file).toLowerCase().startsWith('.env') ||
      ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(path.extname(file).toLowerCase()));
    context.registerFileOutcomes?.(interruption => {
      const snapshot = new Map(fileOutcomes);
      for (const file of eligibleFiles) {
        const id = fileIdentity(context.projectRoot, file);
        if (!snapshot.has(id)) snapshot.set(id, { outcome: interruption, reason: 'SCANNER_INTERRUPTED' });
      }
      return snapshot;
    });
    const projects = discoverProjects(context.projectRoot, files);
    const isMonorepo = projects.length > 1;
    const allRawFindings: RawFinding[] = [];
    const allKnownSecrets = new Set<string>();
    const TRIVIAL_NON_SECRETS = new Set([
      'true',
      'false',
      'null',
      'undefined',
      'production',
      'development',
      'test',
    ]);

    // Pre-discover shared root .env files if the monorepo has a root scope (relRoot === '.')
    const rootScope = isMonorepo ? projects.find((p) => p.relRoot === '.') : undefined;
    const sharedRootEnvFiles = rootScope
      ? (
        await discoverAndParseEnvFiles(
          rootScope.projectRoot,
          context.config.excludeDirs,
          cfg.excludedEnvFiles ?? [],
          context.config.followSymlinks,
          context.config.maxFileSizeBytes,
          context.config.maxFiles,
          rootScope.files
        )
      ).envFiles
      : [];

    const allWorkspaceUsedKeys = new Set<string>();
    const rootOnlyFindingsToFilter: Array<{ scopeRelRoot: string; finding: RawFinding; envKey?: string }> = [];

    for (const scope of projects) {
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: 'Environment scanner aborted before completing all workspace scopes.',
        });
        break;
      }

      const framework =
        cfg.frameworkOverride ?? context.framework ?? detectFramework(scope.projectRoot);

      const envRes = await discoverAndParseEnvFiles(
        scope.projectRoot,
        context.config.excludeDirs,
        cfg.excludedEnvFiles ?? [],
        context.config.followSymlinks,
        context.config.maxFileSizeBytes,
        context.config.maxFiles,
        scope.files
      );
      diagnostics.push(...envRes.diagnostics);
      if (envRes.partial) partial = true;
      for (const env of envRes.envFiles) recordOutcome(env.filePath, 'analyzed');
      for (const diagnostic of envRes.diagnostics) {
        if (diagnostic.file && diagnostic.code && diagnostic.code !== 'GENERATED_FILE_SKIPPED') {
          recordOutcome(path.resolve(scope.projectRoot, diagnostic.file), 'failed', diagnostic.code);
        }
      }

      const exposureRes = await analyzeEnvExposure(scope.projectRoot, envRes.envFiles);
      diagnostics.push(...exposureRes.diagnostics);
      for (const s of exposureRes.knownSecrets) allKnownSecrets.add(s);

      // For child projects in a monorepo, inherit shared root .env keys as fallback declarations
      // (without attributing child dead/empty checks to root .env files)
      const isChildScope = isMonorepo && scope.relRoot !== '.';
      const childDeclaredKeys = new Set(
        envRes.envFiles.filter((e) => e.kind !== 'example').flatMap((e) => e.entries.map((x) => x.key))
      );
      const inheritedRootFiles =
        isChildScope && sharedRootEnvFiles.length > 0
          ? sharedRootEnvFiles
            .filter((rf) => rf.kind !== 'example')
            .map((rf) => ({
              ...rf,
              entries: rf.entries.filter((e) => !childDeclaredKeys.has(e.key)),
            }))
          : [];

      const usageRes = await analyzeVariableUsage(
        scope.projectRoot,
        scope.files,
        [...envRes.envFiles, ...inheritedRootFiles],
        framework,
        context.config.maxFileSizeBytes,
        cfg.sensitiveVarNames,
        cfg.allowedPublicVars,
        {
          abortSignal: context.abortSignal,
          deadlineAt: context.deadlineAt,
          sharedCache: context.sharedCache,
          acquireSource: context.acquireSource,
          recordOutcome,
        }
      );
      diagnostics.push(...usageRes.diagnostics);
      if (usageRes.partial) partial = true;

      for (const u of usageRes.usages) {
        if (!u.isDynamic) allWorkspaceUsedKeys.add(u.key);
      }

      const frameworkFindings = analyzeFrameworkExposure(
        framework,
        envRes.envFiles,
        usageRes.usages,
        cfg
      );
      const configFindings = analyzeConfiguration(envRes.envFiles, cfg);

      for (const ef of envRes.envFiles) {
        if (ef.kind === 'example') continue;
        for (const e of ef.entries) {
          if (!e.value || e.value.length < 4) continue;
          if (TRIVIAL_NON_SECRETS.has(e.value.toLowerCase())) continue;
          if (isSensitiveVarName(e.key, cfg.sensitiveVarNames, cfg.allowedPublicVars)) {
            allKnownSecrets.add(e.value);
          }
        }
      }

      const inheritedRootPaths = new Set(inheritedRootFiles.map((rf) => rf.filePath));
      const scopeFindings = [
        ...exposureRes.findings,
        ...frameworkFindings,
        ...configFindings,
        ...usageRes.findings.filter((f) => {
          // Do not emit ENV-017/ENV-018/ENV-020 on inherited root .env files inside child scopes
          if (
            isChildScope &&
            inheritedRootPaths.has(f.location.file) &&
            (f.ruleId === 'ENV-017' || f.ruleId === 'ENV-018' || f.ruleId === 'ENV-020')
          ) {
            return false;
          }
          return true;
        }),
      ].map((f) => ({
        ...f,
        title:
          isMonorepo && scope.relRoot !== '.' && !f.title.startsWith(`[${scope.relRoot}]`)
            ? `[${scope.relRoot}] ${f.title}`
            : f.title,
        metadata: {
          ...(f.metadata ?? {}),
          projectRoot: scope.relRoot,
          projectName: scope.name,
        },
      }));

      if (isMonorepo && scope.relRoot === '.') {
        for (const f of scopeFindings) {
          if (f.ruleId === 'ENV-020') {
            const keyMatch = f.description.match(/^"([^"]+)"/);
            rootOnlyFindingsToFilter.push({
              scopeRelRoot: scope.relRoot,
              finding: f,
              envKey: keyMatch?.[1],
            });
          } else {
            allRawFindings.push(f);
          }
        }
      } else {
        allRawFindings.push(...scopeFindings);
      }
    }

    // Only report root .env.example ENV-020 unused variables if unused across ALL workspace packages
    for (const item of rootOnlyFindingsToFilter) {
      if (item.envKey && allWorkspaceUsedKeys.has(item.envKey)) {
        continue;
      }
      allRawFindings.push(item.finding);
    }

    const disabledSet = new Set(cfg.disabledRules ?? []);
    const combined: RawFinding[] = allRawFindings
      .filter((f) => !disabledSet.has(f.ruleId))
      .map((f) => {
        const overrideSeverity = cfg.severityOverrides?.[f.ruleId];
        return overrideSeverity ? { ...f, severity: overrideSeverity } : f;
      });

    const timedOut = context.deadlineAt !== undefined && Date.now() >= context.deadlineAt;
    for (const file of eligibleFiles) {
      if (fileOutcomes.has(fileIdentity(context.projectRoot, file))) continue;
      if (timedOut || context.abortSignal?.aborted) {
        recordOutcome(file, timedOut ? 'timedOut' : 'cancelled', timedOut ? 'SCANNER_TIMEOUT' : 'SCANNER_CANCELLED');
      } else if (path.basename(file).toLowerCase().startsWith('.env')) {
        recordOutcome(file, 'excluded', 'ENV_FILE_OUTSIDE_ANALYSIS_SCOPE');
      } else {
        recordOutcome(file, 'skipped', 'ENV_SOURCE_OUTSIDE_ANALYSIS_SCOPE');
      }
    }

    const failedReadCount = diagnostics.filter(
      (d) => d.code === 'UNSUPPORTED_ENCODING' || d.code === 'READ_ERROR' || d.code === 'PERMISSION_DENIED'
    ).length;

    return {
      findings: combined,
      diagnostics,
      knownSecrets: Array.from(allKnownSecrets),
      partial,
      eligibleFilesCount: eligibleFiles.length,
      analyzedFilesCount: Math.max(0, eligibleFiles.length - failedReadCount),
      unsupportedFilesCount: 0,
      fileOutcomes,
    };
  }
}
