// src/scanners/environment/scanner.ts
// First-class Environment Security Service implementing the core Scanner contract.

import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { RawFinding } from '../../core/findings/finding';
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
  public readonly version = '1.2.0';
  // Empty so ScanEngine walks .env* files alongside JS/TS source files
  public readonly supportedExtensions: readonly string[] = [];

  constructor(private readonly defaultConfig: EnvironmentScannerConfig = {}) {}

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

    const framework = cfg.frameworkOverride ?? context.framework ?? detectFramework(context.projectRoot);

    const envRes = await discoverAndParseEnvFiles(
      context.projectRoot,
      context.config.excludeDirs,
      cfg.excludedEnvFiles ?? [],
      context.config.followSymlinks,
      context.config.maxFileSizeBytes,
      context.config.maxFiles,
      files
    );
    diagnostics.push(...envRes.diagnostics);
    if (envRes.partial) partial = true;

    const exposureRes = await analyzeEnvExposure(context.projectRoot, envRes.envFiles);
    diagnostics.push(...exposureRes.diagnostics);

    const usageRes = analyzeVariableUsage(
      context.projectRoot,
      files,
      envRes.envFiles,
      framework,
      context.config.maxFileSizeBytes,
      cfg.sensitiveVarNames,
      cfg.allowedPublicVars
    );
    diagnostics.push(...usageRes.diagnostics);
    if (usageRes.partial) partial = true;

    const frameworkFindings = analyzeFrameworkExposure(
      framework,
      envRes.envFiles,
      usageRes.usages,
      cfg
    );
    const configFindings = analyzeConfiguration(envRes.envFiles, cfg);

    const allKnownSecrets = new Set<string>(exposureRes.knownSecrets);
    const TRIVIAL_NON_SECRETS = new Set(['true', 'false', 'null', 'undefined', 'production', 'development', 'test']);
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

    const disabledSet = new Set(cfg.disabledRules ?? []);
    const combined: RawFinding[] = [
      ...exposureRes.findings,
      ...frameworkFindings,
      ...configFindings,
      ...usageRes.findings,
    ]
      .filter((f) => !disabledSet.has(f.ruleId))
      .map((f) => {
        const overrideSeverity = cfg.severityOverrides?.[f.ruleId];
        return overrideSeverity ? { ...f, severity: overrideSeverity } : f;
      });

    return {
      findings: combined,
      diagnostics,
      knownSecrets: Array.from(allKnownSecrets),
      partial,
    };
  }
}
