// src/scanners/secrets/scanner.ts
// Unified SecretScanner implementing the core Scanner contract.

import * as path from 'path';
import { FileOutcome, FileOutcomeRecord, fileIdentity, recordFileOutcome } from '../../core/engine/fileCoverage';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../core/version';
import { RawFinding } from '../../core/findings/finding';
import { normalizeRelativePath } from '../../core/findings/fingerprint';
import { isKnownBinaryExtension } from '../../utils/filesystem/fileClassifier';
import { readFileSafe, walkFilesSafe } from '../../utils/filesystem/safeFs';
import { GitFileStatus, inspectGitContext } from '../../utils/git/gitContext';
import { redactEvidence } from '../../utils/redaction/redactor';
import { detectConnectionStrings } from './detectors/connectionStringDetector';
import { detectEncodedSecrets } from './detectors/encodedSecretDetector';
import { detectHighEntropySecrets } from './detectors/entropyDetector';
import { detectGenericSecrets } from './detectors/genericDetector';
import { scanGitHistory } from './detectors/gitHistoryScanner';
import { detectPrivateKeys } from './detectors/privateKeyDetector';
import { detectProviderSecrets } from './detectors/providerPatterns';
import { detectTemplateLiteralSecrets } from './detectors/templateLiteralDetector';
import { RawSecretMatch, SecretScannerConfig } from './types';
import { classifySecretConfidence } from './utils/confidence';
import { analyzeMatchContext } from './utils/contextAnalyzer';
import { compileSafeCustomRegex } from './utils/regexSafety';

const DEFAULT_ALLOWED_EXTENSIONS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
  '.vue', '.svelte', '.astro',
  '.json', '.jsonc', '.yaml', '.yml', '.toml',
  '.py', '.rb', '.php', '.java', '.go', '.rs', '.cs', '.kt', '.kts', '.scala', '.swift',
  '.c', '.cc', '.cpp', '.h', '.hpp',
  '.tf', '.tfvars', '.hcl',
  '.pem', '.key', '.crt',
  '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd',
  '.env', '.ini', '.conf', '.config', '.cfg', '.properties', '.xml', '.svg',
  '.txt', '.md', '.rst', '.sql', '.gradle',
]);

const DEFAULT_ALLOWED_FILENAMES = new Set([
  'dockerfile',
  '.env',
  '.npmrc',
  '.pypirc',
]);

function isAllowedTargetFile(
  filePath: string,
  allowedExtensions: Set<string>,
  allowedFilenames: Set<string>
): boolean {
  const base = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();

  if (isKnownBinaryExtension(filePath)) return false;
  if (base.startsWith('.env')) return true;
  if (base.startsWith('dockerfile')) return true;
  if (allowedFilenames.has(base)) return true;
  if (ext && allowedExtensions.has(ext)) return true;

  return false;
}

const PROVIDER_RULE_IDS = new Set([
  'SEC-SECRET-001', 'SEC-SECRET-002', 'SEC-SECRET-003', 'SEC-SECRET-004',
  'SEC-SECRET-005', 'SEC-SECRET-006', 'SEC-SECRET-007', 'SEC-SECRET-008',
  'SEC-SECRET-009', 'SEC-SECRET-010', 'SEC-SECRET-011', 'SEC-SECRET-012',
  'SEC-SECRET-013', 'SEC-SECRET-016',
  'SEC-SECRET-022', 'SEC-SECRET-023', 'SEC-SECRET-024',
]);

function isBinaryContent(content: string): boolean {
  const sample = content.slice(0, 8192);
  return sample.includes('\0');
}

function extractEnclosingContextBlock(fileLines: readonly string[], startLine1Based: number): string {
  const idx = startLine1Based - 1;
  const minIdx = Math.max(0, idx - 5);
  const maxIdx = Math.min(fileLines.length - 1, idx + 5);

  let start = idx;
  let balance = 0;
  for (let i = idx - 1; i >= minIdx; i--) {
    const line = fileLines[i];
    for (let c = line.length - 1; c >= 0; c--) {
      if (line[c] === '}') balance++;
      else if (line[c] === '{') balance--;
    }
    if (balance > 0) {
      start = i + 1;
      break;
    }
    start = i;
    if (balance < 0) {
      break;
    }
  }

  let end = idx;
  balance = 0;
  for (let i = idx + 1; i <= maxIdx; i++) {
    const line = fileLines[i];
    for (let c = 0; c < line.length; c++) {
      if (line[c] === '{') balance++;
      else if (line[c] === '}') balance--;
    }
    end = i;
    if (balance < 0) {
      break;
    }
  }

  return fileLines.slice(start, end + 1).join('\n');
}

export class SecretScanner implements Scanner {
  public readonly id = 'secrets' as const;
  public readonly name = 'Secret Detection Scanner';
  public readonly version = SECURETRAIL_VERSION;
  // Empty means ScanEngine walks all non-excluded files; SecretScanner filters by allowlist + .env*/Dockerfile*
  public readonly supportedExtensions: readonly string[] = [];

  constructor(private readonly defaultConfig: SecretScannerConfig = {}) { }

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const cfg: SecretScannerConfig = {
      ...this.defaultConfig,
      ...(context.secretConfig ?? {}),
    };

    const hasExplicitAllowFilter =
      (cfg.allowedExtensions && cfg.allowedExtensions.length > 0) ||
      (cfg.allowedFilenames && cfg.allowedFilenames.length > 0);
    const allowedExtensions = new Set(
      (cfg.allowedExtensions ?? Array.from(DEFAULT_ALLOWED_EXTENSIONS)).map((e) => e.toLowerCase())
    );
    const allowedFilenames = new Set(
      (cfg.allowedFilenames ?? Array.from(DEFAULT_ALLOWED_FILENAMES)).map((f) => f.toLowerCase())
    );

    const enabledSet = cfg.enabledRules?.length ? new Set(cfg.enabledRules) : null;
    const disabledSet = new Set(cfg.disabledRules ?? []);
    const allowlistValues = new Set([
      ...(context.config.allowlist ?? []),
      ...(cfg.allowlistValues ?? []),
    ]);
    const allowlistRegexes = (cfg.allowlistPatterns ?? []).map((p) =>
      compileSafeCustomRegex(p)
    );
    for (const cr of cfg.customRules ?? []) {
      compileSafeCustomRegex(cr.pattern, cr.flags);
    }

    let files = context.files;
    const diagnostics: ScannerDiagnostic[] = [];
    let partial = false;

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

    const rawFindings: RawFinding[] = [];
    const knownSecrets: string[] = [];
    const emitFinding = (finding: RawFinding) => {
      rawFindings.push(finding);
      context.onPartialFinding?.(finding);
    };

    if (context.abortSignal?.aborted) {
      diagnostics.push({
        level: 'warning',
        code: 'SCANNER_CANCELLED',
        message: 'Secret scanner cancelled before scanning files.',
      });
      return { findings: rawFindings, diagnostics, knownSecrets, partial: true };
    }

    const targetFiles = hasExplicitAllowFilter
      ? files.filter((f) => isAllowedTargetFile(f, allowedExtensions, allowedFilenames))
      : files.filter((f) => !isKnownBinaryExtension(f));
    const fileOutcomes = new Map<string, FileOutcomeRecord>();
    const record = (file: string, outcome: FileOutcome, reason?: string): void =>
      recordFileOutcome(fileOutcomes, context.projectRoot, file, outcome, reason);
    const targetSet = new Set(targetFiles);
    for (const file of files) {
      if (!targetSet.has(file)) record(file, 'unsupported', 'UNSUPPORTED_FILE_TYPE');
    }
    context.registerFileOutcomes?.(interruption => {
      const snapshot = new Map(fileOutcomes);
      for (const file of targetFiles) {
        const id = fileIdentity(context.projectRoot, file);
        if (!snapshot.has(id)) snapshot.set(id, { outcome: interruption, reason: 'SCANNER_INTERRUPTED' });
      }
      return snapshot;
    });
    const recordInterruption = (index: number): void => {
      const timedOut = context.deadlineAt !== undefined && Date.now() >= context.deadlineAt;
      for (const file of targetFiles.slice(index)) {
        record(file, timedOut ? 'timedOut' : 'cancelled', timedOut ? 'SCANNER_TIMEOUT' : 'SCANNER_CANCELLED');
      }
    };
    const unsupportedFilesCount = Math.max(0, files.length - targetFiles.length);
    if (unsupportedFilesCount > 0) {
      partial = true;
      diagnostics.push({
        level: 'warning',
        code: 'UNSUPPORTED_FILE_TYPE',
        message: `Secret scanner skipped ${unsupportedFilesCount} file(s) outside configured extension/filename allowlist`,
      });
    }
    let analyzedFilesCount = 0;
    const targetRelPaths = targetFiles.map((f) => normalizeRelativePath(context.projectRoot, f));
    const gitCtx = await inspectGitContext(context.projectRoot, targetRelPaths, context.abortSignal);
    for (const w of gitCtx.warnings) {
      diagnostics.push({
        level: 'info',
        code: 'GIT_CONTEXT_UNAVAILABLE',
        message: w,
      });
    }

    for (let idx = 0; idx < targetFiles.length; idx++) {
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: `Secret scanner aborted after scanning ${idx}/${targetFiles.length} file(s).`,
        });
        recordInterruption(idx);
        return { findings: rawFindings, diagnostics, knownSecrets, partial: true, fileOutcomes };
      }

      if (idx > 0 && idx % 10 === 0) {
        await new Promise<void>((resolve) => setImmediate(resolve));
      }

      const filePath = targetFiles[idx];
      const relPosix = targetRelPaths[idx];
      const gitStatus = gitCtx.getStatus(relPosix);

      const readRes = readFileSafe(
        filePath,
        context.projectRoot,
        context.config.maxFileSizeBytes,
        context.sharedCache?.pathCache
      );
      if (!readRes.ok || readRes.content === undefined) {
        const code = readRes.diagnostic?.code ?? 'READ_ERROR';
        record(filePath, code === 'BINARY_FILE_SKIPPED' || code === 'UNSUPPORTED_ENCODING' ? 'unsupported' : 'failed', code);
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
            readRes.diagnostic.code === 'READ_ERROR' ||
            readRes.diagnostic.code === 'UNSUPPORTED_ENCODING'
          ) {
            partial = true;
          }
        }
        continue;
      }

      if (isBinaryContent(readRes.content)) {
        record(filePath, 'unsupported', 'BINARY_FILE_SKIPPED');
        continue;
      }
      analyzedFilesCount++;

      const ext = path.extname(filePath).toLowerCase();
      const isEnvFile = path.basename(filePath).toLowerCase().startsWith('.env');
      const isYamlFile = ext === '.yaml' || ext === '.yml';
      const lines = readRes.content.split(/\r\n|\r|\n/);

      let lineTruncated = false;
      let chunkAborted = false;
      const onTruncatedLine = (lineNumber: number) => {
        if (lineTruncated) return;
        lineTruncated = true;
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'LINE_SCAN_TRUNCATED',
          file: relPosix,
          message: `Line ${lineNumber} exceeded safe chunk scan limit and was partially scanned`,
        });
      };
      const chunkControl = {
        abortSignal: context.abortSignal,
        deadlineAt: context.deadlineAt,
        onAborted: () => {
          chunkAborted = true;
        },
      };

      const candidates: RawSecretMatch[] = [
        ...detectProviderSecrets(lines, onTruncatedLine, chunkControl),
        ...detectPrivateKeys(lines),
        ...detectConnectionStrings(lines, onTruncatedLine, chunkControl),
        ...detectEncodedSecrets(lines, onTruncatedLine, chunkControl),
        ...detectTemplateLiteralSecrets(lines, ext),
        ...detectGenericSecrets(lines, isEnvFile, cfg.customRules ?? [], isYamlFile, onTruncatedLine, chunkControl),
        ...detectHighEntropySecrets(
          lines,
          cfg.hexEntropyThreshold,
          cfg.base64EntropyThreshold,
          onTruncatedLine,
          chunkControl
        ),
      ];

      if (chunkAborted) {
        partial = true;
        const timedOut = context.deadlineAt !== undefined && Date.now() >= context.deadlineAt;
        diagnostics.push({
          level: 'warning',
          code: timedOut ? 'SCANNER_TIMEOUT' : 'SCANNER_CANCELLED',
          file: relPosix,
          message: `Secret scanner aborted mid-file while scanning ${relPosix}`,
        });
        recordInterruption(idx);
        return { findings: rawFindings, diagnostics, knownSecrets, partial: true, fileOutcomes };
      }

      const prevLen = rawFindings.length;
      this.processMatches(
        candidates,
        filePath,
        relPosix,
        cfg,
        enabledSet,
        disabledSet,
        allowlistValues,
        allowlistRegexes,
        rawFindings,
        knownSecrets,
        undefined,
        gitStatus,
        lines
      );
      for (let i = prevLen; i < rawFindings.length; i++) {
        context.onPartialFinding?.(rawFindings[i]);
      }
      record(filePath, lineTruncated ? 'partial' : 'analyzed', lineTruncated ? 'LINE_SCAN_TRUNCATED' : undefined);
    }

    // Opt-in Git history scanning
    const runGitHistory = context.gitHistory ?? cfg.gitHistory ?? false;
    if (runGitHistory && !context.abortSignal?.aborted) {
      const gitResult = await scanGitHistory(context.projectRoot, {
        maxCommits: cfg.gitHistoryMaxCommits,
        timeoutMs: cfg.gitHistoryTimeoutMs,
        abortSignal: context.abortSignal,
      });
      diagnostics.push(...gitResult.diagnostics);
      if (gitResult.partial) partial = true;

      for (const gm of gitResult.matches) {
        this.processMatches(
          [gm],
          gm.file,
          gm.file.replace(/\\/g, '/'),
          cfg,
          enabledSet,
          disabledSet,
          allowlistValues,
          allowlistRegexes,
          rawFindings,
          knownSecrets,
          gm.commitHash
        );
      }
    }

    if (targetFiles.length > 0 && analyzedFilesCount === 0) {
      partial = true;
    }

    return {
      findings: rawFindings,
      diagnostics,
      knownSecrets,
      partial,
      eligibleFilesCount: files.length,
      analyzedFilesCount,
      unsupportedFilesCount,
      fileOutcomes,
    };
  }

  private processMatches(
    candidates: readonly RawSecretMatch[],
    filePath: string,
    relPosix: string,
    cfg: SecretScannerConfig,
    enabledSet: Set<string> | null,
    disabledSet: Set<string>,
    allowlistValues: Set<string>,
    allowlistRegexes: RegExp[],
    outFindings: RawFinding[],
    outKnownSecrets: string[],
    commitHash?: string,
    gitStatus?: GitFileStatus,
    fileLines?: readonly string[]
  ): void {
    const emittedProviderValueByLine = new Set<string>();

    for (const match of candidates) {
      if (enabledSet && !enabledSet.has(match.ruleId)) continue;
      if (disabledSet.has(match.ruleId)) continue;

      const isProviderSpecific = PROVIDER_RULE_IDS.has(match.ruleId);
      const lineValueKey = `${match.startLine}:${match.matchedValue}`;
      if (!isProviderSpecific && emittedProviderValueByLine.has(lineValueKey)) {
        continue;
      }

      const valuesToCheck = [match.matchedValue, ...(match.additionalRedactValues ?? [])];
      if (valuesToCheck.some((val) => allowlistValues.has(val))) continue;
      if (
        allowlistRegexes.some((re) =>
          valuesToCheck.some((val) => {
            re.lastIndex = 0;
            return re.test(val);
          })
        )
      ) {
        continue;
      }

      const contextBlock =
        match.ruleId === 'SEC-SECRET-011' && fileLines
          ? extractEnclosingContextBlock(fileLines, match.startLine)
          : undefined;

      const signals = analyzeMatchContext(
        relPosix,
        match.lineText,
        match.matchedValue,
        cfg.placeholderValues,
        gitStatus,
        match.ruleId,
        match.variableName,
        contextBlock
      );
      const classification = classifySecretConfidence(
        match.baseConfidence,
        match.severity,
        signals,
        isProviderSpecific
      );

      if (classification.shouldSuppress) {
        continue;
      }

      if (isProviderSpecific) {
        emittedProviderValueByLine.add(lineValueKey);
      }

      outKnownSecrets.push(match.matchedValue);
      if (match.additionalRedactValues) {
        for (const extra of match.additionalRedactValues) {
          if (extra && extra.length >= 4) outKnownSecrets.push(extra);
        }
      }
      const finalSeverity = cfg.severityOverrides?.[match.ruleId] ?? classification.severity;
      const redactedLine = redactEvidence(match.lineText, valuesToCheck, 200);

      outFindings.push({
        ruleId: match.ruleId,
        scanner: 'secrets',
        title: commitHash ? `${match.title} (Git History ${commitHash})` : match.title,
        description: `${match.description} ${classification.rationale}`,
        severity: finalSeverity,
        confidence: classification.confidence,
        location: {
          file: filePath,
          startLine: match.startLine,
          ...(match.endLine !== undefined ? { endLine: match.endLine } : {}),
          ...(match.startColumn !== undefined ? { startColumn: match.startColumn } : {}),
          ...(match.endColumn !== undefined ? { endColumn: match.endColumn } : {}),
        },
        evidence: redactedLine,
        remediation: match.remediation,
        references: match.references,
        fingerprintDiscriminator: match.discriminator,
        metadata: {
          ...(match.variableName ? { variableName: match.variableName } : {}),
          ...(commitHash ? { commitHash } : {}),
          ...(gitStatus ? { gitStatus } : {}),
          contextClassification: classification.contextClassification,
          contextDimensions: classification.contextDimensions,
          reasonForDetection: classification.rationale,
          isTestFixture: signals.isTestFixture,
        },
      });
      // Note: outFindings is rawFindings; if caller passed onPartialFinding, we emit below
    }
  }
}
