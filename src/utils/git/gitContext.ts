// src/utils/git/gitContext.ts
// Safe, batched Git repository context inspection (tracked, ignored, untracked).
// Supports nested Git repositories and subdirectory scans using execFile with argument arrays.

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { sanitizeErrorMessage } from '../redaction/redactor';
import { GitMetadata, resolveGitMetadata } from './gitMetadata';
import { canonicalPathsEqual, isPathWithinRoot, resolveCanonicalPath } from '../filesystem/safeFs';

export type GitFileStatus = 'tracked' | 'ignored' | 'untracked' | 'unknown';

const NULL_DEVICE = process.platform === 'win32' ? 'NUL' : '/dev/null';

const ALLOWED_GIT_ENV_KEYS = [
  'PATH',
  'SystemRoot',
  'SYSTEMROOT',
  'COMSPEC',
  'ComSpec',
  'PATHEXT',
  'WINDIR',
  'HOME',
  'USERPROFILE',
  'TMPDIR',
  'TEMP',
  'TMP',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TERM',
] as const;

export const SAFE_GIT_CONFIG_ARGS: readonly string[] = [
  '-c', 'core.fsmonitor=false',
  '-c', `core.hooksPath=${NULL_DEVICE}`,
  '-c', 'protocol.ext.allow=never',
  '-c', 'credential.helper=',
  '-c', 'diff.external=false',
  '-c', `core.excludesFile=${NULL_DEVICE}`,
  '-c', `core.attributesFile=${NULL_DEVICE}`,
];

/** Resolve Git only from absolute directories on the operator's PATH. */
export function resolveGitExecutable(command = 'git'): string | undefined {
  if (path.isAbsolute(command)) return command;
  if (command !== 'git') return undefined;
  const executable = process.platform === 'win32' ? 'git.exe' : 'git';
  for (const entry of (process.env.PATH ?? '').split(path.delimiter)) {
    const dir = entry.replace(/^"(.*)"$/, '$1');
    if (!path.isAbsolute(dir)) continue;
    const candidate = path.join(dir, executable);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      // Continue through the operator's search path.
    }
  }
  return undefined;
}

/**
 * Construct a minimal, sanitized environment for Git subprocesses so inherited
 * secrets/tokens and dangerous Git override env vars (GIT_ASKPASS, GIT_SSH_COMMAND,
 * GIT_EXTERNAL_DIFF, GIT_CONFIG_PARAMETERS, etc.) cannot leak or execute.
 */
export function buildSafeGitEnv(metadata?: GitMetadata): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const key of ALLOWED_GIT_ENV_KEYS) {
    if (process.env[key] !== undefined) {
      env[key] = process.env[key];
    }
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_ASKPASS = '';
  env.SSH_ASKPASS = '';
  env.GIT_CONFIG_NOSYSTEM = '1';
  env.GIT_CONFIG_GLOBAL = NULL_DEVICE;
  env.GIT_ATTR_NOSYSTEM = '1';
  env.GIT_OPTIONAL_LOCKS = '0';
  // Inspect only local objects, even when the repository is a partial clone.
  env.GIT_NO_LAZY_FETCH = '1';
  env.GIT_ALLOW_PROTOCOL = '';
  env.GIT_NO_REPLACE_OBJECTS = '1';
  if (metadata) {
    env.GIT_DIR = metadata.gitDir;
    env.GIT_COMMON_DIR = metadata.commonDir;
    env.GIT_WORK_TREE = metadata.workTree;
  }
  return env;
}

export interface GitContextResult {
  isGitRepo: boolean;
  gitAvailable: boolean;
  trackedFiles: Set<string>;
  ignoredFiles: Set<string>;
  warnings: string[];
  getStatus(relPosixPath: string): GitFileStatus;
}

function execFileAsync(
  command: string,
  args: readonly string[],
  metadata: GitMetadata,
  stdinData?: string,
  timeoutMs = 5000,
  abortSignal?: AbortSignal
): Promise<{ stdout: string; stderr: string; exitCode: number; errorCode?: string }> {
  if (abortSignal?.aborted) {
    return Promise.resolve({ stdout: '', stderr: 'Aborted', exitCode: 1, errorCode: 'ABORT_ERR' });
  }

  return new Promise((resolve) => {
    let settled = false;
    let onAbort: (() => void) | undefined;
    const child = execFile(
      command,
      [...args],
      {
        cwd: metadata.workTree,
        env: buildSafeGitEnv(metadata),
        shell: false,
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 8 * 1024 * 1024,
      },
      (err, stdout, stderr) => {
        if (settled) return;
        settled = true;
        if (abortSignal && onAbort) abortSignal.removeEventListener('abort', onAbort);
        if (err) {
          const errno = err as NodeJS.ErrnoException;
          resolve({
            stdout: stdout ?? '',
            stderr: stderr ?? '',
            exitCode: typeof errno.code === 'number' ? errno.code : 1,
            errorCode: typeof errno.code === 'string' ? errno.code : undefined,
          });
          return;
        }
        resolve({ stdout: stdout ?? '', stderr: stderr ?? '', exitCode: 0 });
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
        resolve({ stdout: '', stderr: 'Aborted', exitCode: 1, errorCode: 'ABORT_ERR' });
      };
      abortSignal.addEventListener('abort', onAbort, { once: true });
    }

    if (stdinData !== undefined && child.stdin) {
      child.stdin.on('error', () => undefined);
      child.stdin.write(stdinData);
      child.stdin.end();
    }
  });
}

export function findGitRoot(
  startPath: string,
  dirCache?: Map<string, string | null>
): string | null {
  let current = path.resolve(startPath);
  if (!dirCache) {
    try {
      if (fs.existsSync(current) && fs.statSync(current).isFile()) {
        current = path.dirname(current);
      }
    } catch {
      current = path.dirname(current);
    }
  }
  const visited: string[] = [];
  while (true) {
    if (dirCache && dirCache.has(current)) {
      const cached = dirCache.get(current) ?? null;
      for (const d of visited) dirCache.set(d, cached);
      return cached;
    }
    visited.push(current);
    let hasGitMarker = false;
    try {
      hasGitMarker = Boolean(fs.lstatSync(path.join(current, '.git'), { throwIfNoEntry: false }));
    } catch {
      // An inaccessible marker must also stop discovery at this boundary.
      hasGitMarker = true;
    }
    if (hasGitMarker) {
      if (dirCache) {
        for (const d of visited) dirCache.set(d, current);
      }
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      if (dirCache) {
        for (const d of visited) dirCache.set(d, null);
      }
      return null;
    }
    current = parent;
  }
}

/**
 * Inspect Git tracked and ignored status for a batch of relative POSIX paths
 * relative to projectRoot, grouping by nearest enclosing Git root (handles nested repos).
 */
export async function inspectGitContext(
  projectRoot: string,
  relPosixPaths: readonly string[],
  abortSignal?: AbortSignal
): Promise<GitContextResult> {
  const absRoot = resolveCanonicalPath(projectRoot);
  const dirCache = new Map<string, string | null>();
  if (relPosixPaths.length === 0) {
    const hasRootGit = Boolean(findGitRoot(absRoot, dirCache));
    return {
      isGitRepo: hasRootGit,
      gitAvailable: true,
      trackedFiles: new Set(),
      ignoredFiles: new Set(),
      warnings: [],
      getStatus: () => 'unknown',
    };
  }

  // Group files by their nearest enclosing .git root so nested repos are handled accurately
  const byGitRoot = new Map<string, Array<{ projectRel: string; gitRel: string }>>();
  for (const rel of relPosixPaths) {
    const normProjectRel = rel.replace(/\\/g, '/');
    const absFile = path.resolve(absRoot, normProjectRel);
    const local = path.relative(absRoot, absFile);
    if (!local || !isPathWithinRoot(absRoot, absFile)) continue;
    const gitRoot = findGitRoot(path.dirname(absFile), dirCache);
    if (!gitRoot) continue;
    const gitRel = path.relative(gitRoot, absFile).replace(/\\/g, '/');
    if (!byGitRoot.has(gitRoot)) byGitRoot.set(gitRoot, []);
    byGitRoot.get(gitRoot)!.push({ projectRel: normProjectRel, gitRel });
  }

  if (byGitRoot.size === 0) {
    return {
      isGitRepo: false,
      gitAvailable: true,
      trackedFiles: new Set(),
      ignoredFiles: new Set(),
      warnings: [],
      getStatus: () => 'unknown',
    };
  }

  const warnings: string[] = [];
  const trackedFiles = new Set<string>();
  const ignoredFiles = new Set<string>();
  const failedRoots = new Set<string>();
  const untrackedFiles = new Set<string>();
  let gitAvailable = true;
  const gitExecutable = resolveGitExecutable();

  for (const [gitRoot, entries] of byGitRoot.entries()) {
    if (abortSignal?.aborted) break;
    let metadata: GitMetadata;
    try {
      metadata = resolveGitMetadata(gitRoot);
      if (!canonicalPathsEqual(gitRoot, metadata.workTree)) throw new Error('Git root changed');
    } catch {
      failedRoots.add(gitRoot);
      warnings.push('Git metadata failed trust validation; Git status is unavailable for this repository.');
      continue;
    }
    const lsRes = gitExecutable ? await execFileAsync(
      gitExecutable,
      [...SAFE_GIT_CONFIG_ARGS, '-c', 'core.autocrlf=false', 'ls-files', '-z'],
      metadata,
      undefined,
      5000,
      abortSignal
    ) : { exitCode: 1, stdout: '', stderr: '', errorCode: 'ENOENT' };
    if (lsRes.errorCode === 'ENOENT') {
      gitAvailable = false;
      warnings.push('Git executable not found; Git context verification skipped.');
      return {
        isGitRepo: true,
        gitAvailable: false,
        trackedFiles,
        ignoredFiles,
        warnings,
        getStatus: () => 'unknown',
      };
    }

    if (lsRes.exitCode !== 0) {
      failedRoots.add(gitRoot);
      warnings.push(`git ls-files failed: ${sanitizeErrorMessage(lsRes.stderr || 'unknown error')}`);
      continue;
    }

    const rootTracked = new Set<string>();
    for (const entry of lsRes.stdout.split('\0')) {
      const norm = entry.replace(/\\/g, '/');
      if (norm) rootTracked.add(norm);
    }

    const untrackedCandidates: Array<{ projectRel: string; gitRel: string }> = [];
    for (const item of entries) {
      if (rootTracked.has(item.gitRel)) {
        trackedFiles.add(item.projectRel);
      } else {
        untrackedCandidates.push(item);
      }
    }

    if (untrackedCandidates.length > 0 && gitExecutable) {
      const stdinPayload = untrackedCandidates.map((c) => c.gitRel).join('\0') + '\0';
      const igRes = await execFileAsync(
        gitExecutable,
        [...SAFE_GIT_CONFIG_ARGS, 'check-ignore', '-z', '--stdin'],
        metadata,
        stdinPayload,
        5000,
        abortSignal
      );
      if (igRes.exitCode === 0 && igRes.stdout) {
        const rootIgnored = new Set(
          igRes.stdout
            .split('\0')
            .map((e) => e.replace(/\\/g, '/'))
            .filter(Boolean)
        );
        for (const cand of untrackedCandidates) {
          if (rootIgnored.has(cand.gitRel)) {
            ignoredFiles.add(cand.projectRel);
          }
        }
      } else if (igRes.errorCode || igRes.exitCode > 1) {
        failedRoots.add(gitRoot);
        warnings.push(`git check-ignore failed: ${sanitizeErrorMessage(igRes.stderr || 'unknown error')}`);
      }
      if (!failedRoots.has(gitRoot)) {
        for (const candidate of untrackedCandidates) {
          if (!ignoredFiles.has(candidate.projectRel)) untrackedFiles.add(candidate.projectRel);
        }
      }
    }
  }

  return {
    isGitRepo: true,
    gitAvailable,
    trackedFiles,
    ignoredFiles,
    warnings,
    getStatus: (relPosixPath: string): GitFileStatus => {
      const norm = relPosixPath.replace(/\\/g, '/');
      if (trackedFiles.has(norm)) return 'tracked';
      if (ignoredFiles.has(norm)) return 'ignored';
      return untrackedFiles.has(norm) ? 'untracked' : 'unknown';
    },
  };
}
