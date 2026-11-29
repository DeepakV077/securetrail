// src/scanners/sast/scanner.ts
// SastScanner implementing the unified Scanner contract with rule isolation,
// AST complexity budgets, parse-error diagnostics, and confidence thresholds.

import * as path from 'path';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../core/version';
import { CONFIDENCE_ORDER, RawFinding } from '../../core/findings/finding';
import { normalizeRelativePath } from '../../core/findings/fingerprint';
import { SOURCE_CODE_EXTENSIONS } from '../../utils/filesystem/fileClassifier';
import { readFileSafe, walkFilesSafe } from '../../utils/filesystem/safeFs';
import { sanitizeErrorMessage } from '../../utils/redaction/redactor';
import { TaintTracker } from './analysis/taintTracker';
import { analyzeAppSecurity } from './analyzers/appSecurityAnalyzer';
import { analyzeInjections } from './analyzers/injectionAnalyzer';
import { analyzeSsrfAndPaths } from './analyzers/ssrfAndPathAnalyzer';
import { analyzeXssAndRedirects } from './analyzers/xssAndRedirectAnalyzer';
import { detectSastLanguage, parseSastFile } from './parser/astParser';
import { extractEmbeddedScripts } from './parser/embeddedScriptExtractor';
import { SAST_RULE_MAP } from './rules/sastRules';
import { ParsedSastFile, SastScannerConfig } from './types';

export class SastScanner implements Scanner {
  public readonly id = 'sast' as const;
  public readonly name = 'Static Application Security Testing (SAST)';
  public readonly version = SECURETRAIL_VERSION;
  public readonly supportedExtensions: readonly string[] = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];

  constructor(private readonly defaultConfig: SastScannerConfig = {}) { }

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const cfg: SastScannerConfig = {
      ...this.defaultConfig,
      ...(context.config.sast ?? {}),
      ...(context.sastConfig ?? {}),
    };

    if (cfg.enabled === false) {
      return {
        findings: [],
        diagnostics: [
          {
            level: 'info',
            code: 'SAST_SCANNER_DISABLED',
            message: 'SAST scanner disabled by configuration.',
          },
        ],
      };
    }

    const diagnostics: ScannerDiagnostic[] = [];
    let partial = false;

    let files = context.files;
    let unsupportedCandidates = context.unsupportedFiles ?? [];
    if (!files) {
      const walk = await walkFilesSafe(context.projectRoot, {
        excludeDirs: context.config.excludeDirs,
        extensions: this.supportedExtensions,
        followSymlinks: context.config.followSymlinks,
        maxFileSizeBytes: context.config.maxFileSizeBytes,
        maxFiles: context.config.maxFiles,
      });
      files = walk.files;
      unsupportedCandidates = walk.unsupportedFiles ?? [];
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

    const EMBEDDED_SCRIPT_EXTENSIONS = new Set(['.vue', '.svelte', '.astro']);
    const supportedFiles: string[] = [];
    const embeddedScriptFiles: string[] = [];
    let unsupportedFilesCount = 0;
    const seenUnsupported = new Set<string>();
    for (const f of [...files, ...unsupportedCandidates]) {
      if (detectSastLanguage(f)) {
        supportedFiles.push(f);
      } else {
        const ext = path.extname(f).toLowerCase();
        if (EMBEDDED_SCRIPT_EXTENSIONS.has(ext) && !seenUnsupported.has(f)) {
          seenUnsupported.add(f);
          embeddedScriptFiles.push(f);
          unsupportedFilesCount++;
          partial = true;
        } else if (SOURCE_CODE_EXTENSIONS.has(ext) && !seenUnsupported.has(f)) {
          seenUnsupported.add(f);
          unsupportedFilesCount++;
          partial = true;
          diagnostics.push({
            level: 'warning',
            code: 'UNSUPPORTED_FILE_TYPE',
            file: normalizeRelativePath(context.projectRoot, f),
            message: `SAST does not support ${ext} source files; file was not analyzed`,
          });
        }
      }
    }

    const eligibleFilesCount = supportedFiles.length + unsupportedFilesCount;
    let analyzedFilesCount = 0;
    let timedOutFilesCount = 0;
    let cancelledFilesCount = 0;

    const rawFindings: RawFinding[] = [];
    const disabledSet = new Set(cfg.disabledRules ?? []);
    const enabledCategories = cfg.enabledCategories?.length ? new Set(cfg.enabledCategories) : null;
    const minConfidence = CONFIDENCE_ORDER[cfg.confidenceThreshold ?? 'low'];
    const maxTimePerFile = cfg.maxAnalysisTimeMsPerFile ?? 2_000;

    let processedFiles = 0;
    for (let idx = 0; idx < supportedFiles.length; idx++) {
      const filePath = supportedFiles[idx];
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        cancelledFilesCount = supportedFiles.length - idx;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: 'SAST scanner aborted before completing all files.',
        });
        return {
          findings: rawFindings,
          diagnostics,
          partial: true,
          eligibleFilesCount,
          analyzedFilesCount,
          unsupportedFilesCount,
          timedOutFilesCount,
          cancelledFilesCount,
        };
      }

      if (processedFiles > 0 && processedFiles % 10 === 0) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
      processedFiles++;

      const fileStart = Date.now();
      const readRes = readFileSafe(
        filePath,
        context.projectRoot,
        context.config.maxFileSizeBytes,
        context.sharedCache?.pathCache
      );
      if (!readRes.ok || readRes.content === undefined) {
        if (readRes.diagnostic) {
          diagnostics.push({
            level:
              readRes.diagnostic.code === 'PERMISSION_DENIED' ||
                readRes.diagnostic.code === 'READ_ERROR'
                ? 'error'
                : 'warning',
            message: readRes.diagnostic.message,
            file: readRes.diagnostic.file,
            code: readRes.diagnostic.code,
          });
          if (
            readRes.diagnostic.code === 'PERMISSION_DENIED' ||
            readRes.diagnostic.code === 'READ_ERROR'
          ) {
            partial = true;
          }
        }
        continue;
      }

      const relPath = normalizeRelativePath(context.projectRoot, filePath);
      const parsed = parseSastFile(filePath, relPath, readRes.content, cfg, context.sharedCache);
      if (!parsed) continue;

      if (parsed.abortedByBudget) {
        diagnostics.push({
          level: 'warning',
          code: 'SAST_BUDGET_EXCEEDED',
          file: relPath,
          message: parsed.abortedByBudget,
        });
        partial = true;
        continue;
      }

      if (parsed.hasMaterialParseErrors) {
        partial = true;
        const firstErr = parsed.parseErrors[0];
        diagnostics.push({
          level: 'warning',
          code: 'SAST_PARSE_ERROR',
          file: relPath,
          message: `Syntax/parse error at line ${firstErr.line}: ${firstErr.message}`,
        });
      }

      if (!parsed.ast) continue;

      let tracker: TaintTracker;
      try {
        tracker = new TaintTracker(parsed.ast, {
          interprocedural: cfg.interprocedural,
          maxCallDepth: cfg.maxCallDepth,
        });
      } catch (err) {
        partial = true;
        diagnostics.push({
          level: 'error',
          code: 'SAST_TAINT_ERROR',
          file: relPath,
          message: `Taint analysis failed: ${sanitizeErrorMessage(err)}`,
        });
        continue;
      }

      // Rule execution isolation: each analyzer runs independently
      const analyzerRunners: Array<{ name: string; run: () => RawFinding[] }> = [
        { name: 'injection', run: () => analyzeInjections(parsed, tracker) },
        { name: 'xss-redirect', run: () => analyzeXssAndRedirects(parsed, tracker) },
        { name: 'ssrf-path', run: () => analyzeSsrfAndPaths(parsed, tracker) },
        { name: 'appsec', run: () => analyzeAppSecurity(parsed) },
      ];

      let fileTimedOut = false;
      for (const runner of analyzerRunners) {
        if (Date.now() - fileStart > maxTimePerFile) {
          partial = true;
          fileTimedOut = true;
          timedOutFilesCount++;
          diagnostics.push({
            level: 'warning',
            code: 'SAST_FILE_TIMEOUT',
            file: relPath,
            message: `Per-file analysis budget (${maxTimePerFile}ms) exceeded before ${runner.name}`,
          });
          break;
        }

        try {
          const results = runner.run();
          for (const f of results) {
            if (disabledSet.has(f.ruleId)) continue;
            const ruleMeta = SAST_RULE_MAP.get(f.ruleId);
            if (enabledCategories && ruleMeta && !enabledCategories.has(ruleMeta.category)) continue;
            if (CONFIDENCE_ORDER[f.confidence] < minConfidence) continue;

            const overrideSev = cfg.severityOverrides?.[f.ruleId];
            const finalFinding = overrideSev ? { ...f, severity: overrideSev } : f;
            rawFindings.push(finalFinding);
            context.onPartialFinding?.(finalFinding);
          }
        } catch (err) {
          partial = true;
          diagnostics.push({
            level: 'error',
            code: 'SAST_ANALYZER_ERROR',
            file: relPath,
            message: `Analyzer "${runner.name}" failed: ${sanitizeErrorMessage(err)}`,
          });
        }
      }
      if (!fileTimedOut) {
        analyzedFilesCount++;
      }
    }

    // Narrowly scoped embedded <script> / frontmatter analysis for .vue, .svelte, .astro
    for (const filePath of embeddedScriptFiles) {
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        cancelledFilesCount++;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: 'SAST scanner aborted during embedded script extraction.',
        });
        break;
      }

      const readRes = readFileSafe(
        filePath,
        context.projectRoot,
        context.config.maxFileSizeBytes,
        context.sharedCache?.pathCache
      );
      if (!readRes.ok || readRes.content === undefined) continue;

      const relPath = normalizeRelativePath(context.projectRoot, filePath);
      diagnostics.push({
        level: 'warning',
        code: 'SAST_TEMPLATE_NOT_ANALYZED',
        file: relPath,
        message: `SAST analyzed embedded <script> blocks in ${path.extname(filePath).toLowerCase()} only; template markup is not analyzed`,
      });

      const extracted = extractEmbeddedScripts(filePath, readRes.content);
      if (!extracted) continue;
      if (extracted.hasMalformedBlocks) {
        diagnostics.push({
          level: 'warning',
          code: 'SAST_PARSE_ERROR',
          file: relPath,
          message: extracted.malformedReason ?? 'Malformed embedded script block',
        });
      }

      for (const block of extracted.blocks) {
        const parsed: ParsedSastFile | null = parseSastFile(
          filePath,
          relPath,
          block.alignedCode,
          cfg,
          undefined,
          block.language
        );
        if (!parsed) continue;
        if (parsed.hasMaterialParseErrors && parsed.parseErrors[0]) {
          diagnostics.push({
            level: 'warning',
            code: 'SAST_PARSE_ERROR',
            file: relPath,
            message: `Syntax/parse error at line ${parsed.parseErrors[0].line}: ${parsed.parseErrors[0].message}`,
          });
        }
        if (!parsed.ast) continue;
        let tracker: TaintTracker;
        try {
          tracker = new TaintTracker(parsed.ast, {
            interprocedural: cfg.interprocedural,
            maxCallDepth: cfg.maxCallDepth,
          });
        } catch {
          continue;
        }
        for (const runner of [
          () => analyzeInjections(parsed, tracker),
          () => analyzeXssAndRedirects(parsed, tracker),
          () => analyzeSsrfAndPaths(parsed, tracker),
          () => analyzeAppSecurity(parsed),
        ]) {
          try {
            for (const f of runner()) {
              if (disabledSet.has(f.ruleId)) continue;
              const ruleMeta = SAST_RULE_MAP.get(f.ruleId);
              if (enabledCategories && ruleMeta && !enabledCategories.has(ruleMeta.category)) continue;
              if (CONFIDENCE_ORDER[f.confidence] < minConfidence) continue;
              const overrideSev = cfg.severityOverrides?.[f.ruleId];
              const finalFinding = overrideSev ? { ...f, severity: overrideSev } : f;
              rawFindings.push(finalFinding);
              context.onPartialFinding?.(finalFinding);
            }
          } catch {
            // Isolated analyzer failure
          }
        }
      }
    }

    return {
      findings: rawFindings,
      diagnostics,
      partial,
      eligibleFilesCount,
      analyzedFilesCount,
      unsupportedFilesCount,
      timedOutFilesCount,
      cancelledFilesCount,
    };
  }
}
