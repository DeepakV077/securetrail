// src/scanners/sast/scanner.ts
// SastScanner implementing the unified Scanner contract with rule isolation,
// AST complexity budgets, parse-error diagnostics, and confidence thresholds.

import * as path from 'path';
import { FileOutcomeRecord, fileIdentity } from '../../core/engine/fileCoverage';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../core/version';
import { CONFIDENCE_ORDER, RawFinding } from '../../core/findings/finding';
import { normalizeRelativePath } from '../../core/findings/fingerprint';
import { SOURCE_CODE_EXTENSIONS } from '../../utils/filesystem/fileClassifier';
import { readFileSafe, walkFilesSafe } from '../../utils/filesystem/safeFs';
import { sanitizeErrorMessage } from '../../utils/redaction/redactor';
import {
  extractModuleSummary,
  propagateCrossModuleSummaries,
} from './analysis/moduleSummary';
import { TaintTracker } from './analysis/taintTracker';
import { analyzeAppSecurity } from './analyzers/appSecurityAnalyzer';
import { analyzeInjections } from './analyzers/injectionAnalyzer';
import { analyzeSsrfAndPaths } from './analyzers/ssrfAndPathAnalyzer';
import { analyzeXssAndRedirects } from './analyzers/xssAndRedirectAnalyzer';
import { detectSastLanguage, parseSastFile } from './parser/astParser';
import { extractEmbeddedScripts } from './parser/embeddedScriptExtractor';
import { SAST_RULE_MAP } from './rules/sastRules';
import { ModuleTaintSummary, ParsedSastFile, SastScannerConfig } from './types';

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
    const analyzedPaths = new Set<string>();
    const analyzedEmbeddedPaths = new Set<string>();
    const buildFileOutcomes = (interruption?: 'timedOut' | 'cancelled' | 'failed'): Map<string, FileOutcomeRecord> => {
      const byFile = new Map<string, string[]>();
      for (const diagnostic of diagnostics) {
        if (!diagnostic.file || !diagnostic.code) continue;
        const key = fileIdentity(context.projectRoot, diagnostic.file);
        const codes = byFile.get(key) ?? [];
        codes.push(diagnostic.code);
        byFile.set(key, codes);
      }
      const embedded = new Set(embeddedScriptFiles);
      const outcomes = new Map<string, FileOutcomeRecord>();
      for (const file of [...supportedFiles, ...seenUnsupported]) {
        const id = fileIdentity(context.projectRoot, file);
        const codes = byFile.get(id) ?? [];
        const completed = analyzedPaths.has(id) || analyzedEmbeddedPaths.has(id);
        const failure = codes.find(code => [
          'SAST_PARSE_ERROR', 'SAST_BUDGET_EXCEEDED', 'SAST_ANALYZER_ERROR',
          'SAST_TAINT_ERROR', 'SAST_TAINT_BUDGET_EXCEEDED', 'READ_ERROR',
          'PERMISSION_DENIED', 'PATH_OUTSIDE_ROOT', 'FILE_TOO_LARGE',
          'UNSUPPORTED_ENCODING', 'SYMLINK_SKIPPED',
        ].includes(code));
        if (codes.includes('SAST_FILE_TIMEOUT')) {
          outcomes.set(id, { outcome: 'timedOut', reason: 'SAST_FILE_TIMEOUT' });
        } else if (failure) {
          outcomes.set(id, { outcome: completed ? 'partial' : 'failed', reason: failure });
        } else if (completed) {
          outcomes.set(id, embedded.has(file)
            ? { outcome: 'partial', reason: 'SAST_TEMPLATE_NOT_ANALYZED' }
            : { outcome: 'analyzed' });
        } else if (codes.includes('UNSUPPORTED_FILE_TYPE') || codes.includes('SAST_TEMPLATE_NOT_ANALYZED')) {
          outcomes.set(id, { outcome: 'unsupported', reason: codes.includes('UNSUPPORTED_FILE_TYPE')
            ? 'UNSUPPORTED_FILE_TYPE' : 'SAST_TEMPLATE_NOT_ANALYZED' });
        } else if (interruption) {
          outcomes.set(id, { outcome: interruption, reason: 'SCANNER_INTERRUPTED' });
        } else {
          outcomes.set(id, { outcome: 'skipped', reason: 'SAST_LANGUAGE_EXCLUDED' });
        }
      }
      return outcomes;
    };
    context.registerFileOutcomes?.(buildFileOutcomes);
    const interruption = (): 'timedOut' | 'cancelled' | undefined =>
      context.deadlineAt !== undefined && Date.now() >= context.deadlineAt ? 'timedOut'
        : context.abortSignal?.aborted ? 'cancelled' : undefined;

    const rawFindings: RawFinding[] = [];
    const disabledSet = new Set(cfg.disabledRules ?? []);
    const enabledCategories = cfg.enabledCategories?.length ? new Set(cfg.enabledCategories) : null;
    const minConfidence = CONFIDENCE_ORDER[cfg.confidenceThreshold ?? 'low'];
    const maxTimePerFile = cfg.maxAnalysisTimeMsPerFile ?? 2_000;

    const knownSupportedSet = new Set(supportedFiles.map((f) => path.normalize(f)));
    const parsedByFile = new Map<string, ParsedSastFile>();
    const moduleSummaries = new Map<string, ModuleTaintSummary>();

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
          fileOutcomes: buildFileOutcomes(interruption()),
        };
      }

      if (processedFiles > 0 && processedFiles % 10 === 0) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
      processedFiles++;

      const readRes = context.acquireSource
        ? await context.acquireSource(filePath, context.projectRoot, context.config.maxFileSizeBytes,
          context.abortSignal, context.deadlineAt)
        : readFileSafe(
        filePath,
        context.projectRoot,
        context.config.maxFileSizeBytes,
        context.sharedCache?.pathCache
      );
      if (!readRes) {
        return {
          findings: rawFindings,
          diagnostics,
          partial: true,
          eligibleFilesCount,
          analyzedFilesCount,
          unsupportedFilesCount,
          timedOutFilesCount,
          cancelledFilesCount: supportedFiles.length - idx,
          fileOutcomes: buildFileOutcomes(interruption()),
        };
      }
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
      const parsed = parseSastFile(filePath, relPath, readRes.content, cfg);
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

      parsedByFile.set(path.normalize(filePath), parsed);
      if (cfg.interprocedural !== false) {
        try {
          const summary = extractModuleSummary(parsed, knownSupportedSet);
          moduleSummaries.set(path.normalize(filePath), summary);
          for (const dyn of summary.dynamicImports) {
            diagnostics.push({
              level: 'info',
              code: 'SAST_DYNAMIC_IMPORT_UNSUPPORTED',
              file: relPath,
              message: `Dynamic ${dyn.kind}() at line ${dyn.line} cannot be resolved statically for cross-module taint.`,
            });
          }
        } catch {
          // Non-fatal: intra-file taint analysis still proceeds below
        }
      }
    }

    if (cfg.interprocedural !== false && moduleSummaries.size > 1) {
      const propResult = propagateCrossModuleSummaries(
        moduleSummaries,
        parsedByFile,
        undefined,
        context.abortSignal,
        context.deadlineAt
      );
      for (const cycle of propResult.circularImports) {
        diagnostics.push({
          level: 'info',
          code: 'SAST_CIRCULAR_IMPORT',
          message: `Circular import detected (${cycle}); cross-module taint approximated via bounded fixpoint.`,
        });
      }
      if (propResult.budgetExhausted) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'SAST_TAINT_BUDGET_EXCEEDED',
          message: `Cross-module taint fixpoint exhausted ${propResult.iterations} iteration budget; results may be partial.`,
        });
      }
    }

    for (const [normPath, parsed] of parsedByFile) {
      const relPath = parsed.relPath;
      const fileStart = Date.now();

      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        cancelledFilesCount += parsedByFile.size;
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
          fileOutcomes: buildFileOutcomes(interruption()),
        };
      }

      // Cross-module propagation is finished. Other files use module summaries.
      parsedByFile.delete(normPath);
      let tracker: TaintTracker;
      try {
        tracker = new TaintTracker(parsed.ast!, {
          interprocedural: cfg.interprocedural,
          maxCallDepth: cfg.maxCallDepth,
          moduleSummary: moduleSummaries.get(normPath),
          allModuleSummaries: moduleSummaries,
        });
        const taintDiag = tracker.getAnalysisDiagnostics();
        if (taintDiag.budgetExhausted) {
          partial = true;
          diagnostics.push({
            level: 'warning',
            code: 'SAST_TAINT_BUDGET_EXCEEDED',
            file: relPath,
            message: `Intra-file taint fixpoint exhausted ${taintDiag.fixpointIterations} iteration budget.`,
          });
        }
        if (taintDiag.callDepthTruncated) {
          diagnostics.push({
            level: 'info',
            code: 'SAST_CALL_DEPTH_EXCEEDED',
            file: relPath,
            message: `Interprocedural call summary depth exceeded maxCallDepth (${cfg.maxCallDepth ?? 3}).`,
          });
        }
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
        analyzedPaths.add(fileIdentity(context.projectRoot, parsed.filePath));
      }
    }

    // Narrowly scoped embedded <script> / frontmatter analysis for .vue, .svelte, .astro
    for (const [index, filePath] of embeddedScriptFiles.entries()) {
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        cancelledFilesCount += embeddedScriptFiles.length - index;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: 'SAST scanner aborted during embedded script extraction.',
        });
        break;
      }

      const fileStart = Date.now();
      const relPath = normalizeRelativePath(context.projectRoot, filePath);
      const readRes = readFileSafe(
        filePath,
        context.projectRoot,
        context.config.maxFileSizeBytes,
        context.sharedCache?.pathCache
      );
      if (!readRes.ok || readRes.content === undefined) {
        diagnostics.push({
          level: 'warning',
          code: readRes.diagnostic?.code ?? 'READ_ERROR',
          file: relPath,
          message: 'SAST could not read the embedded script source safely.',
        });
        continue;
      }

      diagnostics.push({
        level: 'warning',
        code: 'SAST_TEMPLATE_NOT_ANALYZED',
        file: relPath,
        message: `SAST supports embedded script analysis only in ${path.extname(filePath).toLowerCase()}; template markup is outside coverage.`,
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

      let fileTimedOut = false;
      const exceedsBudget = (): boolean => {
        if (Date.now() - fileStart <= maxTimePerFile) return false;
        if (!fileTimedOut) {
          fileTimedOut = true;
          timedOutFilesCount++;
          diagnostics.push({
            level: 'warning',
            code: 'SAST_FILE_TIMEOUT',
            file: relPath,
            message: `Embedded script analysis exceeded the per-file budget (${maxTimePerFile}ms).`,
          });
        }
        return true;
      };
      for (const block of extracted.blocks) {
        if (exceedsBudget()) break;
        const parsed: ParsedSastFile | null = parseSastFile(
          filePath,
          relPath,
          block.alignedCode,
          cfg,
          undefined,
          block.language
        );
        if (!parsed) {
          diagnostics.push({
            level: 'info',
            code: 'SAST_LANGUAGE_EXCLUDED',
            file: relPath,
            message: `Embedded script language ${block.language} is excluded by scanner configuration.`,
          });
          continue;
        }
        if (parsed.abortedByBudget) {
          diagnostics.push({
            level: 'warning',
            code: 'SAST_BUDGET_EXCEEDED',
            file: relPath,
            message: parsed.abortedByBudget,
          });
          continue;
        }
        if (parsed.hasMaterialParseErrors && parsed.parseErrors[0]) {
          diagnostics.push({
            level: 'warning',
            code: 'SAST_PARSE_ERROR',
            file: relPath,
            message: `Syntax/parse error in embedded script: ${sanitizeErrorMessage(parsed.parseErrors[0].message)}`,
          });
        }
        if (!parsed.ast) continue;
        let tracker: TaintTracker;
        try {
          tracker = new TaintTracker(parsed.ast, {
            interprocedural: cfg.interprocedural,
            maxCallDepth: cfg.maxCallDepth,
          });
          const taint = tracker.getAnalysisDiagnostics();
          if (taint.budgetExhausted) {
            diagnostics.push({
              level: 'warning',
              code: 'SAST_TAINT_BUDGET_EXCEEDED',
              file: relPath,
              message: `Embedded taint analysis exhausted its budget after ${taint.fixpointIterations} iterations.`,
            });
          }
        } catch (err) {
          diagnostics.push({
            level: 'error',
            code: 'SAST_TAINT_ERROR',
            file: relPath,
            message: `Embedded taint analysis failed: ${sanitizeErrorMessage(err)}`,
          });
          continue;
        }
        for (const runner of [
          () => analyzeInjections(parsed, tracker),
          () => analyzeXssAndRedirects(parsed, tracker),
          () => analyzeSsrfAndPaths(parsed, tracker),
          () => analyzeAppSecurity(parsed),
        ]) {
          if (exceedsBudget()) break;
          try {
            analyzedEmbeddedPaths.add(fileIdentity(context.projectRoot, filePath));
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
          } catch (err) {
            diagnostics.push({
              level: 'error',
              code: 'SAST_ANALYZER_ERROR',
              file: relPath,
              message: `Embedded analyzer failed: ${sanitizeErrorMessage(err)}`,
            });
          }
        }
        if (exceedsBudget()) break;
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
      fileOutcomes: buildFileOutcomes(interruption()),
    };
  }
}
