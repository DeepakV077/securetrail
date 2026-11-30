// src/scanners/secrets/detectors/gitHistoryScanner.ts
// Opt-in Git history secret scanner.
// Uses execFile with argument arrays (never shell interpolation), bounded commits/timeout,
// and never exposes raw commit content or secret values.

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { ScannerDiagnostic } from '../../../core/engine/scanContext';
import { buildSafeGitEnv, resolveGitExecutable, SAFE_GIT_CONFIG_ARGS } from '../../../utils/git/gitContext';
import { GitMetadata, resolveGitMetadata } from '../../../utils/git/gitMetadata';
import { sanitizeErrorMessage } from '../../../utils/redaction/redactor';
import { RawSecretMatch } from '../types';
import { detectConnectionStrings } from './connectionStringDetector';
import { detectPrivateKeys } from './privateKeyDetector';
import { detectProviderSecrets } from './providerPatterns';

export interface GitHistoryOptions {
  maxCommits?: number;
  timeoutMs?: number;
  gitExecutable?: string;
  abortSignal?: AbortSignal;
}

export interface GitHistoryResult {
  matches: Array<RawSecretMatch & { file: string; commitHash: string }>;
  diagnostics: ScannerDiagnostic[];
  partial: boolean;
}

const DEFAULT_MAX_COMMITS = 100;
const DEFAULT_GIT_TIMEOUT_MS = 10_000;
const MAX_GIT_BUFFER_BYTES = 10 * 1024 * 1024; // 10 MB

function execGitAsync(
  gitBin: string,
  args: string[],
  metadata: GitMetadata,
  timeoutMs: number,
  abortSignal?: AbortSignal
): Promise<string> {
  if (abortSignal?.aborted) {
    const err = new Error('Git history scan aborted') as NodeJS.ErrnoException;
    err.code = 'ABORT_ERR';
    return Promise.reject(err);
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let onAbort: (() => void) | undefined;
    const child = execFile(
      gitBin,
      args,
      {
        cwd: metadata.workTree,
        env: buildSafeGitEnv(metadata),
        shell: false,
        timeout: timeoutMs,
        maxBuffer: MAX_GIT_BUFFER_BYTES,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        if (abortSignal && onAbort) abortSignal.removeEventListener('abort', onAbort);
        if (err) {
          const message = stderr?.trim() || err.message;
          const wrapped = new Error(message) as NodeJS.ErrnoException;
          wrapped.code = (err as NodeJS.ErrnoException).code;
          reject(wrapped);
          return;
        }
        resolve(stdout);
      }
    );

    if (abortSignal) {
      onAbort = () => {
        if (settled) return;
        settled = true;
        try {
          child.kill();
        } catch {
          // ignore
        }
        const err = new Error('Git history scan aborted') as NodeJS.ErrnoException;
        err.code = 'ABORT_ERR';
        reject(err);
      };
      abortSignal.addEventListener('abort', onAbort, { once: true });
    }
  });
}

/**
 * Scan recent Git commit diffs (added lines) for leaked credentials.
 * Disabled by default; only runs when explicitly enabled.
 */
export async function scanGitHistory(
  projectRoot: string,
  options: GitHistoryOptions = {}
): Promise<GitHistoryResult> {
  const diagnostics: ScannerDiagnostic[] = [];
  const matches: Array<RawSecretMatch & { file: string; commitHash: string }> = [];
  const gitDir = path.join(projectRoot, '.git');

  if (!fs.lstatSync(gitDir, { throwIfNoEntry: false })) {
    diagnostics.push({
      level: 'info',
      code: 'GIT_NOT_A_REPO',
      message: 'Skipped Git history scan: no .git directory found.',
    });
    return { matches, diagnostics, partial: false };
  }
  let metadata: GitMetadata;
  try {
    metadata = resolveGitMetadata(projectRoot);
  } catch {
    diagnostics.push({
      level: 'warning',
      code: 'GIT_METADATA_UNTRUSTED',
      message: 'Git metadata failed trust validation; Git history coverage is unavailable.',
    });
    return { matches, diagnostics, partial: true };
  }

  const gitBin = resolveGitExecutable(options.gitExecutable);
  if (!gitBin) {
    diagnostics.push({
      level: 'error',
      code: 'GIT_NOT_FOUND',
      message: 'Git executable not found; cannot perform Git history scan.',
    });
    return { matches, diagnostics, partial: true };
  }
  const maxCommits = Math.max(1, options.maxCommits ?? DEFAULT_MAX_COMMITS);
  const timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_GIT_TIMEOUT_MS);

  // Check for shallow clone
  try {
    const shallowOut = await execGitAsync(
      gitBin,
      [...SAFE_GIT_CONFIG_ARGS, 'rev-parse', '--is-shallow-repository'],
      metadata,
      timeoutMs,
      options.abortSignal
    );
    if (shallowOut.trim() === 'true') {
      diagnostics.push({
        level: 'warning',
        code: 'GIT_SHALLOW_REPO',
        message: 'Repository is a shallow clone; Git history coverage is incomplete.',
      });
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      diagnostics.push({
        level: 'error',
        code: 'GIT_NOT_FOUND',
        message: 'Git executable not found; cannot perform Git history scan.',
      });
      return { matches, diagnostics, partial: true };
    }
    diagnostics.push({
      level: 'warning',
      code: 'GIT_CHECK_FAILED',
      message: `Git repository check failed: ${sanitizeErrorMessage(err)}`,
    });
    return { matches, diagnostics, partial: true };
  }

  let logOutput = '';
  try {
    logOutput = await execGitAsync(
      gitBin,
      [
        ...SAFE_GIT_CONFIG_ARGS,
        'log',
        '-p',
        '--no-textconv',
        '--no-color',
        '--no-ext-diff',
        '--no-notes',
        '--no-show-signature',
        '--no-decorate',
        '--submodule=short',
        '--root',
        '--src-prefix=a/',
        '--dst-prefix=b/',
        `--max-count=${maxCommits}`,
        '--format=COMMIT:%H',
      ],
      metadata,
      timeoutMs,
      options.abortSignal
    );
  } catch (err) {
    const msg = sanitizeErrorMessage(err);
    // Empty repository with no commits yet
    if (msg.includes('does not have any commits yet') || msg.includes('bad default revision')) {
      diagnostics.push({
        level: 'info',
        code: 'GIT_EMPTY_HISTORY',
        message: 'Repository has no commits yet.',
      });
      return { matches, diagnostics, partial: false };
    }

    diagnostics.push({
      level: 'error',
      code: 'GIT_HISTORY_SCAN_FAILED',
      message: `Git history scan failed or timed out: ${msg}`,
    });
    return { matches, diagnostics, partial: true };
  }

  // Parse unified diff safely line-by-line
  let currentCommit = 'unknown';
  let currentFile = '.git-history';
  let currentLine = 1;

  const lines = logOutput.split(/\r?\n/);
  for (const rawLine of lines) {
    if (rawLine.startsWith('COMMIT:')) {
      currentCommit = rawLine.slice(7).trim().slice(0, 12) || 'unknown';
      continue;
    }

    if (rawLine.startsWith('+++ b/')) {
      currentFile = rawLine.slice(6).trim() || '.git-history';
      continue;
    }

    const hunkMatch = rawLine.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunkMatch) {
      currentLine = parseInt(hunkMatch[1], 10) || 1;
      continue;
    }

    // Only inspect added lines ('+' but not '+++')
    if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      const addedContent = rawLine.slice(1);
      const lineArr = [addedContent];

      const chunkControl = { abortSignal: options.abortSignal };
      const detected = [
        ...detectProviderSecrets(lineArr, undefined, chunkControl),
        ...detectConnectionStrings(lineArr, undefined, chunkControl),
        ...detectPrivateKeys(lineArr),
      ];

      for (const m of detected) {
        matches.push({
          ...m,
          startLine: currentLine,
          file: currentFile,
          commitHash: currentCommit,
          discriminator: `git:${currentCommit}:${currentFile}:${currentLine}:${m.ruleId}`,
        });
      }
      currentLine++;
    } else if (!rawLine.startsWith('-')) {
      currentLine++;
    }
  }

  return {
    matches,
    diagnostics,
    partial: diagnostics.some((d) => d.level === 'warning' || d.level === 'error'),
  };
}
