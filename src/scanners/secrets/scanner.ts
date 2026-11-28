// src/scanners/secrets/scanner.ts
// Unified SecretScanner implementing the core Scanner contract.

import * as path from 'path';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { RawFinding } from '../../core/findings/finding';
import { normalizeRelativePath } from '../../core/findings/fingerprint';
import { readFileSafe, walkFilesSafe } from '../../utils/filesystem/safeFs';
import { GitFileStatus, inspectGitContext } from '../../utils/git/gitContext';
import { redactEvidence } from '../../utils/redaction/redactor';
import { detectConnectionStrings } from './detectors/connectionStringDetector';
import { detectHighEntropySecrets } from './detectors/entropyDetector';
import { detectGenericSecrets } from './detectors/genericDetector';
import { scanGitHistory } from './detectors/gitHistoryScanner';
import { detectPrivateKeys } from './detectors/privateKeyDetector';
import { detectProviderSecrets } from './detectors/providerPatterns';
import { RawSecretMatch, SecretScannerConfig } from './types';
import { classifySecretConfidence } from './utils/confidence';
import { analyzeMatchContext } from './utils/contextAnalyzer';
import { compileSafeCustomRegex } from './utils/regexSafety';

const DEFAULT_ALLOWED_EXTENSIONS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
  '.json', '.yaml', '.yml', '.toml',
  '.py', '.sh', '.bash', '.zsh',
  '.env', '.ini', '.conf', '.config', '.properties', '.xml', '.svg',
]);

const DEFAULT_ALLOWED_FILENAMES = new Set([
  'dockerfile',
  '.env',
  '.npmrc',
  '.pypirc',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico',
  '.pdf', '.zip', '.gz', '.tar', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.lockb',
  '.mp3', '.mp4', '.wav', '.mov', '.avi', '.wasm',
]);

const PROVIDER_RULE_IDS = new Set([
  'SEC-SECRET-001', 'SEC-SECRET-002', 'SEC-SECRET-003', 'SEC-SECRET-004',
  'SEC-SECRET-005', 'SEC-SECRET-006', 'SEC-SECRET-007', 'SEC-SECRET-008',
  'SEC-SECRET-009', 'SEC-SECRET-010', 'SEC-SECRET-011', 'SEC-SECRET-012',
  'SEC-SECRET-013', 'SEC-SECRET-016',
]);

function isAllowedTargetFile(
  filePath: string,
  allowedExtensions: Set<string>,
  allowedFilenames: Set<string>
): boolean {
  const base = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();

  if (BINARY_EXTENSIONS.has(ext)) return false;
  if (base.startsWith('.env')) return true;
  if (base.startsWith('dockerfile')) return true;
  if (allowedFilenames.has(base)) return true;
  if (ext && allowedExtensions.has(ext)) return true;

  return false;
}

function isBinaryContent(content: string): boolean {
  const sample = content.slice(0, 8192);
  return sample.includes('\0');
}

export class SecretScanner implements Scanner {
  public readonly id = 'secrets' as const;
  public readonly name = 'Secret Detection Scanner';
  public readonly version = '1.1.0';
  // Empty means ScanEngine walks all non-excluded files; SecretScanner filters by allowlist + .env*/Dockerfile*
  public readonly supportedExtensions: readonly string[] = [];

  constructor(private readonly defaultConfig: SecretScannerConfig = {}) { }

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const cfg: SecretScannerConfig = {
      ...this.defaultConfig,
      ...(context.secretConfig ?? {}),
    };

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

    const targetFiles = files.filter((f) => isAllowedTargetFile(f, allowedExtensions, allowedFilenames));
    const targetRelPaths = targetFiles.map((f) => normalizeRelativePath(context.projectRoot, f));
    const gitCtx = await inspectGitContext(context.projectRoot, targetRelPaths);
    for (const w of gitCtx.warnings) {
      diagnostics.push({
        level: 'info',
        code: 'GIT_CONTEXT_UNAVAILABLE',
        message: w,
      });
    }

    for (let idx = 0; idx < targetFiles.length; idx++) {
      const filePath = targetFiles[idx];
      const relPosix = targetRelPaths[idx];
      const gitStatus = gitCtx.getStatus(relPosix);

      const readRes = readFileSafe(filePath, context.projectRoot, context.config.maxFileSizeBytes);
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

      if (isBinaryContent(readRes.content)) {
        continue;
      }

      const isEnvFile = path.basename(filePath).toLowerCase().startsWith('.env');
      const lines = readRes.content.split(/\r?\n/);

      const candidates: RawSecretMatch[] = [
        ...detectProviderSecrets(lines),
        ...detectPrivateKeys(lines),
        ...detectConnectionStrings(lines),
        ...detectGenericSecrets(lines, isEnvFile, cfg.customRules ?? []),
        ...detectHighEntropySecrets(
          lines,
          cfg.hexEntropyThreshold,
          cfg.base64EntropyThreshold
        ),
      ];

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
        gitStatus
      );
    }

    // Opt-in Git history scanning
    const runGitHistory = context.gitHistory ?? cfg.gitHistory ?? false;
    if (runGitHistory) {
      const gitResult = await scanGitHistory(context.projectRoot, {
        maxCommits: cfg.gitHistoryMaxCommits,
        timeoutMs: cfg.gitHistoryTimeoutMs,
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

    return {
      findings: rawFindings,
      diagnostics,
      knownSecrets,
      partial,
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
    gitStatus?: GitFileStatus
  ): void {
    for (const match of candidates) {
      if (enabledSet && !enabledSet.has(match.ruleId)) continue;
      if (disabledSet.has(match.ruleId)) continue;

      if (allowlistValues.has(match.matchedValue)) continue;
      if (
        allowlistRegexes.some((re) => {
          re.lastIndex = 0;
          return re.test(match.matchedValue);
        })
      ) {
        continue;
      }

      const signals = analyzeMatchContext(
        relPosix,
        match.lineText,
        match.matchedValue,
        cfg.placeholderValues,
        gitStatus
      );
      const isProviderSpecific = PROVIDER_RULE_IDS.has(match.ruleId);
      const classification = classifySecretConfidence(
        match.baseConfidence,
        match.severity,
        signals,
        isProviderSpecific
      );

      if (classification.shouldSuppress) {
        continue;
      }

      outKnownSecrets.push(match.matchedValue);
      const finalSeverity = cfg.severityOverrides?.[match.ruleId] ?? classification.severity;
      const redactedLine = redactEvidence(match.lineText, [match.matchedValue], 200);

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
    }
  }
}
