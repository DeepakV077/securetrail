// src/utils/filesystem/safeFs.ts
// Secure filesystem traversal with path-boundary checks, symlink safeguards,
// file-size limits, and explicit permission/I/O diagnostics.

import * as fs from 'fs';
import * as path from 'path';
import { PathBoundaryError } from '../../core/errors/scanErrors';
import { FileOutcomeRecord } from '../../core/engine/fileCoverage';
import { compileIgnoreRules } from '../ignoreConfig';
import { compilePathGlob } from '../globMatcher';
import {
  decodeTextBuffer,
  hasBinaryMagicBytes,
  isGeneratedArtifactFile,
  isKnownBinaryExtension,
  TextEncoding,
} from './fileClassifier';

export interface FileDiagnostic {
  file: string;
  code:
  | 'SYMLINK_SKIPPED'
  | 'FILE_TOO_LARGE'
  | 'PERMISSION_DENIED'
  | 'READ_ERROR'
  | 'PATH_OUTSIDE_ROOT'
  | 'MAX_FILES_REACHED'
  | 'GENERATED_FILE_SKIPPED'
  | 'BINARY_FILE_SKIPPED'
  | 'UNSUPPORTED_ENCODING'
  | 'INVALID_IGNORE_PATTERN';
  message: string;
}

export interface WalkOptions {
  excludeDirs?: readonly string[];
  extensions?: readonly string[];
  include?: readonly string[];
  followSymlinks?: boolean;
  skipBinaryFiles?: boolean;
  skipGeneratedFiles?: boolean;
  maxFileSizeBytes?: number;
  maxFiles?: number;
  abortSignal?: AbortSignal;
  collectFileOutcomes?: boolean;
}

export interface WalkResult {
  files: string[];
  unsupportedFiles?: string[];
  diagnostics: FileDiagnostic[];
  skippedGeneratedFiles?: number;
  binaryFilesSkipped?: number;
  excludedFilesCount?: number;
  oversizedFilesSkipped?: number;
  readFailures?: number;
  excludedDirsMatched?: string[];
  fileOutcomes?: Map<string, FileOutcomeRecord>;
}

export interface SafeReadResult {
  ok: boolean;
  content?: string;
  encoding?: TextEncoding;
  diagnostic?: FileDiagnostic;
}

export interface PathResolutionCache {
  rootRealpaths: Map<string, string>;
  dirRealpaths: Map<string, string>;
}

export type PathBoundaryReason = 'within-root' | 'parent-traversal' | 'different-root';

export interface CanonicalPathComparison {
  /** Platform-normalized path identities used for segment-aware comparison. */
  canonicalRoot: string;
  canonicalTarget: string;
  relativePath: string;
  boundaryReason: PathBoundaryReason;
  isWithinRoot: boolean;
}

function comparablePath(target: string, platform: NodeJS.Platform): string {
  if (platform !== 'win32') return path.posix.normalize(target);
  let normalized = target.replace(/\//g, '\\');
  if (/^\\\\\?\\UNC\\/i.test(normalized)) {
    normalized = `\\\\${normalized.slice(8)}`;
  } else if (/^\\\\\?\\[a-z]:\\/i.test(normalized)) {
    normalized = normalized.slice(4);
  }
  normalized = path.win32.normalize(normalized);
  return normalized.replace(/^([a-z]):/i, (_match, drive: string) => `${drive.toUpperCase()}:`);
}

/**
 * Compare canonical path identities using the host's path rules. Windows extended
 * drive/UNC spellings and drive-letter case are normalized before segment-aware
 * relative comparison; POSIX aliases are canonicalized by resolveCanonicalPath.
 */
export function compareCanonicalPaths(
  root: string,
  target: string,
  platform: NodeJS.Platform = process.platform
): CanonicalPathComparison {
  const canonicalRoot = comparablePath(root, platform);
  const canonicalTarget = comparablePath(target, platform);
  const pathApi = platform === 'win32' ? path.win32 : path.posix;
  const relativePath = pathApi.relative(canonicalRoot, canonicalTarget);
  const isParentTraversal = relativePath === '..' ||
    relativePath.startsWith(`..${pathApi.sep}`);
  const isDifferentRoot = pathApi.isAbsolute(relativePath);
  const isWithinRoot = !isParentTraversal && !isDifferentRoot;
  return {
    canonicalRoot,
    canonicalTarget,
    relativePath,
    boundaryReason: isWithinRoot ? 'within-root'
      : isDifferentRoot ? 'different-root' : 'parent-traversal',
    isWithinRoot,
  };
}

export function canonicalPathsEqual(
  left: string,
  right: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  return compareCanonicalPaths(left, right, platform).relativePath === '';
}

export function isPathWithinRoot(
  root: string,
  target: string,
  platform: NodeJS.Platform = process.platform
): boolean {
  return compareCanonicalPaths(root, target, platform).isWithinRoot;
}

export function createPathResolutionCache(): PathResolutionCache {
  return { rootRealpaths: new Map(), dirRealpaths: new Map() };
}

export const DEFAULT_MAX_FILE_SIZE_BYTES = 1024 * 1024; // 1 MB
export const DEFAULT_MAX_FILES = 10_000;

export function assertCurrentContainment(root: string, target: string): void {
  // Compare against the original canonical root. Re-resolving the root
  // would not detect a replacement at the same path, and an escaped leaf
  // is rejected even when the root itself was replaced by a link.
  const current = fs.realpathSync.native(target);
  if (!isPathWithinRoot(root, current)) {
    throw new PathBoundaryError('target', 'Path changed or escapes project root');
  }
}

/**
 * Resolve the canonical (realpath) form of a path, falling back to path.resolve
 * when the path does not yet exist or cannot be realpath-resolved.
 */
export function resolveCanonicalPath(
  targetPath: string,
  cache?: Map<string, string>
): string {
  const abs = path.resolve(targetPath);
  const cached = cache?.get(abs);
  if (cached) return cached;
  let resolved: string;
  try {
    resolved = fs.realpathSync.native(abs);
  } catch {
    resolved = abs;
  }
  if (cache && cache.size < 4096) {
    cache.set(abs, resolved);
  }
  return resolved;
}

/**
 * Resolve a target path and verify it stays strictly within root (including symlink realpath).
 */
export function resolveWithinRoot(
  root: string,
  targetPath: string,
  cache?: PathResolutionCache
): string {
  return resolveContainedPath(resolveCanonicalPath(root, cache?.rootRealpaths), targetPath, cache).resolved;
}

function resolveContainedPath(
  realRoot: string,
  targetPath: string,
  cache?: PathResolutionCache,
  verifyBeforeRead = false
): { resolved: string; initialStat?: fs.Stats } {
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(realRoot, targetPath);

  if (!path.isAbsolute(targetPath) && !isPathWithinRoot(realRoot, candidate)) {
    throw new PathBoundaryError('target', 'Target path escapes project root');
  }

  let realParent: string | undefined;
  try {
    const parentDir = path.dirname(candidate);
    realParent = resolveCanonicalPath(parentDir, cache?.dirRealpaths);
    if (!isPathWithinRoot(realRoot, realParent)) {
      throw new PathBoundaryError('parent', 'Target path escapes project root');
    }
    const resolved = path.join(realParent, path.basename(candidate));
    const samePath = resolved === candidate;
    if (verifyBeforeRead && samePath) assertCurrentContainment(realRoot, candidate);
    const stat = fs.lstatSync(candidate);
    if (!stat.isSymbolicLink()) {
      return verifyBeforeRead && samePath ? { resolved, initialStat: stat } : { resolved };
    }
  } catch (err) {
    if (err instanceof PathBoundaryError) throw err;
    // Fall through to full realpath check below (e.g. symlink or ENOENT)
  }

  try {
    const realCandidate = fs.realpathSync.native(candidate);
    if (!isPathWithinRoot(realRoot, realCandidate)) {
      throw new PathBoundaryError('target', 'Symlink target escapes project root');
    }
    return { resolved: realCandidate };
  } catch (err) {
    if (err instanceof PathBoundaryError) throw err;
    const fallbackCandidate = realParent
      ? path.join(realParent, path.basename(candidate))
      : candidate;
    if (!isPathWithinRoot(realRoot, fallbackCandidate)) {
      throw new PathBoundaryError('target', 'Target path escapes project root');
    }
    return { resolved: fallbackCandidate };
  }
}

/**
 * Safely walk a project directory without following symlinks by default,
 * enforcing size/file limits, and recording all permission/I/O issues as diagnostics.
 */
export async function walkFilesSafe(root: string, options: WalkOptions = {}): Promise<WalkResult> {
  const absRoot = path.resolve(root);
  const realRoot = fs.existsSync(absRoot) ? fs.realpathSync.native(absRoot) : absRoot;

  const ignoreMatcher = compileIgnoreRules(options.excludeDirs ?? []);
  const extSet = options.extensions?.length
    ? new Set(options.extensions.map((e) => e.toLowerCase()))
    : null;
  const followSymlinks = options.followSymlinks ?? false;
  const skipGeneratedFiles = options.skipGeneratedFiles ?? true;
  const includeMatchers = (options.include ?? []).map((pat) => {
    const normPat = pat.replace(/\\/g, '/').replace(/^\.\//, '');
    if (normPat.endsWith('/**')) {
      const prefix = normPat.slice(0, -3);
      return (relPosix: string) => relPosix === prefix || relPosix.startsWith(prefix + '/');
    }
    if (normPat.startsWith('*.')) {
      const suffix = normPat.slice(1);
      return (relPosix: string) => relPosix.endsWith(suffix);
    }
    if (normPat.includes('*')) {
      return compilePathGlob(normPat, { question: true });
    }
    return (relPosix: string) => relPosix === normPat || relPosix.endsWith('/' + normPat);
  });
  const maxFileSizeBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const abortSignal = options.abortSignal;

  const files: string[] = [];
  const unsupportedFiles: string[] = [];
  const fileOutcomes = options.collectFileOutcomes ? new Map<string, FileOutcomeRecord>() : undefined;
  const diagnostics: FileDiagnostic[] = ignoreMatcher.diagnostics.map((d) => ({
    file: '.securetrailignore',
    code: d.code,
    message: d.message,
  }));
  const visitedRealDirs = new Set<string>();
  const excludedDirsMatchedSet = new Set<string>();
  let skippedGeneratedFiles = 0;
  let binaryFilesSkipped = 0;
  let excludedFilesCount = 0;
  let oversizedFilesSkipped = 0;
  let readFailures = 0;

  function matchesExplicitInclude(relPosix: string): boolean {
    if (includeMatchers.length === 0) return false;
    return includeMatchers.some((fn) => fn(relPosix));
  }

  async function walkDir(dir: string): Promise<void> {
    if (abortSignal?.aborted || files.length >= maxFiles) return;

    let entries: fs.Dirent[];
    try {
      assertCurrentContainment(realRoot, dir);
      const before = fs.lstatSync(dir);
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
      assertCurrentContainment(realRoot, dir);
      const after = fs.lstatSync(dir);
      if (before.dev !== after.dev || before.ino !== after.ino || !after.isDirectory()) {
        throw new Error('Directory changed during traversal');
      }
    } catch (err) {
      readFailures++;
      const code = (err as NodeJS.ErrnoException).code;
      diagnostics.push({
        file: path.relative(realRoot, dir) || '.',
        code: err instanceof PathBoundaryError ? 'PATH_OUTSIDE_ROOT'
          : code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'READ_ERROR',
        message: `Cannot read directory: ${(err as Error).message}`,
      });
      return;
    }

    // Deterministic traversal order
    entries.sort((a, b) => a.name.localeCompare(b.name));

    const pendingFiles: Array<{ fullPath: string; relPosix: string }> = [];
    const flushPendingFiles = async () => {
      if (pendingFiles.length === 0) return;
      const batchSize = 16;
      for (let i = 0; i < pendingFiles.length; i += batchSize) {
        if (abortSignal?.aborted) break;
        if (files.length >= maxFiles) {
          diagnostics.push({
            file: path.relative(realRoot, dir) || '.',
            code: 'MAX_FILES_REACHED',
            message: `Stopped traversal after reaching maxFiles limit (${maxFiles})`,
          });
          break;
        }
        const slice = pendingFiles.slice(i, i + batchSize);
        const stats = await Promise.all(
          slice.map(async ({ fullPath, relPosix }) => {
            try {
              const stat = await fs.promises.lstat(fullPath);
              return { fullPath, relPosix, stat, err: null as unknown };
            } catch (err) {
              return { fullPath, relPosix, stat: null as fs.Stats | null, err };
            }
          })
        );
        for (const item of stats) {
          if (abortSignal?.aborted) break;
          if (files.length >= maxFiles) {
            diagnostics.push({
              file: path.relative(realRoot, dir) || '.',
              code: 'MAX_FILES_REACHED',
              message: `Stopped traversal after reaching maxFiles limit (${maxFiles})`,
            });
            break;
          }
          if (item.err || !item.stat) {
            const code = (item.err as NodeJS.ErrnoException)?.code;
            fileOutcomes?.set(item.relPosix, { outcome: 'failed', reason: code ?? 'READ_ERROR' });
            diagnostics.push({
              file: item.relPosix,
              code: code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'READ_ERROR',
              message: (item.err as Error)?.message ?? 'Failed to stat file',
            });
          } else {
            await handleFile(item.fullPath, item.relPosix, item.stat);
          }
        }
      }
      pendingFiles.length = 0;
    };

    for (const entry of entries) {
      if (abortSignal?.aborted) return;
      if (files.length >= maxFiles) {
        diagnostics.push({
          file: path.relative(realRoot, dir) || '.',
          code: 'MAX_FILES_REACHED',
          message: `Stopped traversal after reaching maxFiles limit (${maxFiles})`,
        });
        return;
      }

      const fullPath = path.join(dir, entry.name);
      const relPosix = path.relative(realRoot, fullPath).replace(/\\/g, '/');

      const isDir = entry.isDirectory();
      if (ignoreMatcher.isIgnored(relPosix, entry.name, isDir)) {
        if (!matchesExplicitInclude(relPosix)) {
          if (isDir && ignoreMatcher.hasPotentialNegationUnder(relPosix)) {
            // Descend so negated paths inside this directory can still be un-ignored
          } else {
            if (isDir) {
              excludedDirsMatchedSet.add(relPosix);
            } else {
              excludedFilesCount++;
              if (entry.isFile()) fileOutcomes?.set(relPosix, { outcome: 'excluded', reason: 'IGNORE_RULE' });
            }
            continue;
          }
        }
      }

      if (entry.isSymbolicLink()) {
        await flushPendingFiles();
        if (!followSymlinks) {
          diagnostics.push({
            file: relPosix,
            code: 'SYMLINK_SKIPPED',
            message: 'Skipped symbolic link (followSymlinks is disabled)',
          });
          continue;
        }

        try {
          const resolved = resolveWithinRoot(realRoot, fullPath);
          const stat = await fs.promises.stat(resolved);
          if (stat.isDirectory()) {
            if (!visitedRealDirs.has(resolved)) {
              visitedRealDirs.add(resolved);
              await walkDir(resolved);
            }
          } else if (stat.isFile()) {
            await handleFile(resolved, relPosix, stat);
          }
        } catch (err) {
          diagnostics.push({
            file: relPosix,
            code: err instanceof PathBoundaryError ? 'PATH_OUTSIDE_ROOT' : 'READ_ERROR',
            message: (err as Error).message,
          });
        }
        continue;
      }

      if (entry.isDirectory()) {
        await flushPendingFiles();
        try {
          const realDir = fs.realpathSync.native(fullPath);
          if (!visitedRealDirs.has(realDir)) {
            visitedRealDirs.add(realDir);
            await walkDir(fullPath);
          }
        } catch (err) {
          diagnostics.push({
            file: relPosix,
            code: 'READ_ERROR',
            message: (err as Error).message,
          });
        }
        continue;
      }

      if (entry.isFile()) {
        pendingFiles.push({ fullPath, relPosix });
      }
    }

    await flushPendingFiles();
  }

  async function isBinaryFileByMagic(fullPath: string, initial: fs.Stats): Promise<boolean> {
    let fh: fs.promises.FileHandle | undefined;
    try {
      assertCurrentContainment(realRoot, fullPath);
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
      fh = await fs.promises.open(fullPath, flags);
      const opened = await fh.stat();
      assertCurrentContainment(realRoot, fullPath);
      if (!opened.isFile() || opened.dev !== initial.dev || opened.ino !== initial.ino) {
        throw new Error('File changed during binary classification');
      }
      const buf = Buffer.alloc(8192);
      const { bytesRead } = await fh.read(buf, 0, 8192, 0);
      assertCurrentContainment(realRoot, fullPath);
      return hasBinaryMagicBytes(buf.subarray(0, bytesRead));
    } finally {
      if (fh) {
        await fh.close().catch(() => undefined);
      }
    }
  }

  async function handleFile(fullPath: string, relPosix: string, stat: fs.Stats): Promise<void> {
    if ((options.skipBinaryFiles ?? true) && isKnownBinaryExtension(fullPath)) {
      binaryFilesSkipped++;
      fileOutcomes?.set(relPosix, { outcome: 'unsupported', reason: 'BINARY_FILE_SKIPPED' });
      return;
    }

    if (skipGeneratedFiles && !matchesExplicitInclude(relPosix)) {
      const gen = isGeneratedArtifactFile(fullPath);
      if (gen.isGenerated) {
        skippedGeneratedFiles++;
        fileOutcomes?.set(relPosix, { outcome: 'skipped', reason: 'GENERATED_FILE_SKIPPED' });
        diagnostics.push({
          file: relPosix,
          code: 'GENERATED_FILE_SKIPPED',
          message: `Skipped ${gen.reason ?? 'generated artifact'}`,
        });
        return;
      }
    }

    if (options.skipBinaryFiles ?? true) {
      try {
        if (await isBinaryFileByMagic(fullPath, stat)) {
          binaryFilesSkipped++;
          fileOutcomes?.set(relPosix, { outcome: 'unsupported', reason: 'BINARY_FILE_SKIPPED' });
          diagnostics.push({
            file: relPosix,
            code: 'BINARY_FILE_SKIPPED',
            message: 'Skipped binary file (magic header or NUL bytes detected)',
          });
          return;
        }
      } catch (err) {
        readFailures++;
        fileOutcomes?.set(relPosix, { outcome: 'failed', reason: 'CLASSIFICATION_FAILED' });
        const code = (err as NodeJS.ErrnoException).code;
        diagnostics.push({
          file: relPosix,
          code: err instanceof PathBoundaryError ? 'PATH_OUTSIDE_ROOT'
            : code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'READ_ERROR',
          message: 'File could not be safely classified',
        });
        return;
      }
    }

    if (stat.size > maxFileSizeBytes) {
      oversizedFilesSkipped++;
      fileOutcomes?.set(relPosix, { outcome: 'skipped', reason: 'FILE_TOO_LARGE' });
      diagnostics.push({
        file: relPosix,
        code: 'FILE_TOO_LARGE',
        message: `Skipped file exceeding ${maxFileSizeBytes} bytes (${stat.size} bytes)`,
      });
      return;
    }

    if (extSet) {
      const ext = path.extname(fullPath).toLowerCase();
      if (!extSet.has(ext)) {
        unsupportedFiles.push(fullPath);
        return;
      }
    }

    files.push(fullPath);
  }

  if (fs.existsSync(realRoot)) {
    visitedRealDirs.add(realRoot);
    await walkDir(realRoot);
  }

  return {
    files,
    ...(unsupportedFiles.length > 0 ? { unsupportedFiles } : {}),
    diagnostics,
    skippedGeneratedFiles,
    binaryFilesSkipped,
    excludedFilesCount,
    oversizedFilesSkipped,
    readFailures,
    excludedDirsMatched: Array.from(excludedDirsMatchedSet).sort(),
    ...(fileOutcomes ? { fileOutcomes } : {}),
  };
}

/**
 * Safely read a regular file within projectRoot using descriptor-based validation
 * (fstat, dev/ino identity check, bounded chunked read, O_NOFOLLOW/O_NONBLOCK where supported).
 *
 * Residual limitation: Node.js userland fs lacks per-component openat() directory-fd
 * traversal, so concurrent parent-directory renames between resolveWithinRoot() and
 * openSync() cannot be eliminated completely.
 */
export function readFileSafe(
  filePath: string,
  projectRoot: string,
  maxBytes = DEFAULT_MAX_FILE_SIZE_BYTES,
  cache?: PathResolutionCache,
  acquisition?: { active: () => boolean }
): SafeReadResult {
  const canonicalRoot = resolveCanonicalPath(projectRoot, cache?.rootRealpaths);
  let fd: number | undefined;
  try {
    const { resolved, initialStat } = resolveContainedPath(canonicalRoot, filePath, cache, true);
    const relDiagPath = path.relative(canonicalRoot, resolved).replace(/\\/g, '/');
    if (!initialStat) assertCurrentContainment(canonicalRoot, resolved);
    const preStat = initialStat ?? fs.lstatSync(resolved);
    if (preStat.isSymbolicLink()) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'SYMLINK_SKIPPED',
          message: 'Refusing to read symbolic link directly',
        },
      };
    }
    if (!preStat.isFile()) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'READ_ERROR',
          message: 'Refusing to read non-regular file (directory, FIFO, device, or socket)',
        },
      };
    }
    if (preStat.size > maxBytes) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'FILE_TOO_LARGE',
          message: `File exceeds max size of ${maxBytes} bytes`,
        },
      };
    }

    let openFlags = fs.constants.O_RDONLY;
    if (typeof fs.constants.O_NOFOLLOW === 'number') {
      openFlags |= fs.constants.O_NOFOLLOW;
    }
    if (typeof fs.constants.O_NONBLOCK === 'number') {
      openFlags |= fs.constants.O_NONBLOCK;
    }

    fd = fs.openSync(resolved, openFlags);
    const fdStat = fs.fstatSync(fd);
    assertCurrentContainment(canonicalRoot, resolved);
    if (!fdStat.isFile()) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'READ_ERROR',
          message: 'Refusing to read non-regular file descriptor',
        },
      };
    }
    if (
      preStat.ino !== 0 &&
      fdStat.ino !== 0 &&
      (preStat.dev !== fdStat.dev || preStat.ino !== fdStat.ino)
    ) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'READ_ERROR',
          message: 'File identity changed between stat and open (TOCTOU guard)',
        },
      };
    }
    if (fdStat.size > maxBytes) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'FILE_TOO_LARGE',
          message: `File exceeds max size of ${maxBytes} bytes`,
        },
      };
    }

    // Bounded chunked read (reads at most maxBytes + 1 bytes even if file grows mid-read).
    // Size initial buffer from fdStat.size + 1 so normal files complete in a single readSync syscall.
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    while (totalBytes <= maxBytes) {
      if (acquisition && !acquisition.active()) throw new Error('Source acquisition interrupted');
      const remaining = maxBytes + 1 - totalBytes;
      const hint = totalBytes === 0 ? Math.max(fdStat.size + 1, 256) : 65_536;
      const toRead = Math.min(65_536, remaining, hint);
      const chunk = Buffer.allocUnsafe(toRead);
      const bytesRead = fs.readSync(fd, chunk, 0, toRead, null);
      if (bytesRead === 0) break;
      chunks.push(bytesRead === toRead ? chunk : chunk.subarray(0, bytesRead));
      totalBytes += bytesRead;
    }

    if (totalBytes > maxBytes) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code: 'FILE_TOO_LARGE',
          message: `File exceeds max size of ${maxBytes} bytes`,
        },
      };
    }

    const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalBytes);
    assertCurrentContainment(canonicalRoot, resolved);
    if (acquisition) {
      const finalFd = fs.fstatSync(fd);
      const finalPath = fs.lstatSync(resolved);
      const sameObservation = (stat: fs.Stats): boolean =>
        stat.isFile() && stat.dev === fdStat.dev && stat.ino === fdStat.ino &&
        stat.size === fdStat.size && stat.mtimeMs === fdStat.mtimeMs && stat.ctimeMs === fdStat.ctimeMs;
      if (!sameObservation(finalFd) || !sameObservation(finalPath) || totalBytes !== fdStat.size) {
        throw new Error('Source changed during acquisition');
      }
    }
    const decoded = decodeTextBuffer(buf);
    if (!decoded.ok || decoded.content === undefined) {
      return {
        ok: false,
        diagnostic: {
          file: relDiagPath,
          code:
            decoded.errorCode === 'BINARY_CONTENT'
              ? 'BINARY_FILE_SKIPPED'
              : 'UNSUPPORTED_ENCODING',
          message: decoded.message ?? 'Unable to decode file as text',
        },
      };
    }
    return { ok: true, content: decoded.content, encoding: decoded.encoding };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return {
      ok: false,
      diagnostic: {
        file: filePath,
        code:
          err instanceof PathBoundaryError
            ? 'PATH_OUTSIDE_ROOT'
            : code === 'EACCES' || code === 'EPERM'
              ? 'PERMISSION_DENIED'
              : code === 'ELOOP'
                ? 'SYMLINK_SKIPPED'
                : 'READ_ERROR',
        message: (err as Error).message,
      },
    };
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }
}
