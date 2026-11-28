// src/utils/filesystem/safeFs.ts
// Secure filesystem traversal with path-boundary checks, symlink safeguards,
// file-size limits, and explicit permission/I/O diagnostics.

import * as fs from 'fs';
import * as path from 'path';
import { PathBoundaryError } from '../../core/errors/scanErrors';
import { hasBinaryMagicBytes, isKnownBinaryExtension } from './fileClassifier';

export interface FileDiagnostic {
  file: string;
  code: 'SYMLINK_SKIPPED' | 'FILE_TOO_LARGE' | 'PERMISSION_DENIED' | 'READ_ERROR' | 'PATH_OUTSIDE_ROOT' | 'MAX_FILES_REACHED';
  message: string;
}

export interface WalkOptions {
  excludeDirs?: readonly string[];
  extensions?: readonly string[];
  followSymlinks?: boolean;
  skipBinaryFiles?: boolean;
  maxFileSizeBytes?: number;
  maxFiles?: number;
}

export interface WalkResult {
  files: string[];
  diagnostics: FileDiagnostic[];
}

export interface SafeReadResult {
  ok: boolean;
  content?: string;
  diagnostic?: FileDiagnostic;
}

export const DEFAULT_MAX_FILE_SIZE_BYTES = 1024 * 1024; // 1 MB
export const DEFAULT_MAX_FILES = 10_000;

/**
 * Resolve a target path and verify it stays strictly within root (including symlink realpath).
 */
export function resolveWithinRoot(root: string, targetPath: string): string {
  const realRoot = fs.existsSync(root) ? fs.realpathSync(root) : path.resolve(root);
  const candidate = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(realRoot, targetPath);

  const rel = path.relative(realRoot, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new PathBoundaryError(targetPath, 'Target path escapes project root');
  }

  if (fs.existsSync(candidate)) {
    const realCandidate = fs.realpathSync(candidate);
    const realRel = path.relative(realRoot, realCandidate);
    if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
      throw new PathBoundaryError(targetPath, 'Symlink target escapes project root');
    }
    return realCandidate;
  }

  return candidate;
}

/**
 * Check if a directory or file name matches any exclude entry.
 */
function isExcluded(relPosixPath: string, name: string, excludeSet: Set<string>): boolean {
  if (excludeSet.has(name) || excludeSet.has(relPosixPath)) return true;
  for (const pattern of excludeSet) {
    if (pattern.endsWith('/**')) {
      const prefix = pattern.slice(0, -3);
      if (relPosixPath === prefix || relPosixPath.startsWith(prefix + '/')) return true;
    }
    if (relPosixPath.startsWith(pattern + '/')) return true;
  }
  return false;
}

/**
 * Safely walk a project directory without following symlinks by default,
 * enforcing size/file limits, and recording all permission/I/O issues as diagnostics.
 */
export async function walkFilesSafe(root: string, options: WalkOptions = {}): Promise<WalkResult> {
  const absRoot = path.resolve(root);
  const realRoot = fs.existsSync(absRoot) ? fs.realpathSync(absRoot) : absRoot;

  const excludeSet = new Set(options.excludeDirs ?? []);
  const extSet = options.extensions?.length
    ? new Set(options.extensions.map((e) => e.toLowerCase()))
    : null;
  const followSymlinks = options.followSymlinks ?? false;
  const maxFileSizeBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE_BYTES;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;

  const files: string[] = [];
  const diagnostics: FileDiagnostic[] = [];
  const visitedRealDirs = new Set<string>();

  async function walkDir(dir: string): Promise<void> {
    if (files.length >= maxFiles) return;

    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      diagnostics.push({
        file: path.relative(realRoot, dir) || '.',
        code: code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'READ_ERROR',
        message: `Cannot read directory: ${(err as Error).message}`,
      });
      return;
    }

    // Deterministic traversal order
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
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

      if (isExcluded(relPosix, entry.name, excludeSet)) {
        continue;
      }

      if (entry.isSymbolicLink()) {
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
        try {
          const realDir = fs.realpathSync(fullPath);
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
        try {
          const stat = await fs.promises.lstat(fullPath);
          await handleFile(fullPath, relPosix, stat);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code;
          diagnostics.push({
            file: relPosix,
            code: code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'READ_ERROR',
            message: (err as Error).message,
          });
        }
      }
    }
  }

  async function isOversizedBinaryByMagic(fullPath: string): Promise<boolean> {
    let fh: fs.promises.FileHandle | undefined;
    try {
      fh = await fs.promises.open(fullPath, 'r');
      const buf = Buffer.alloc(512);
      const { bytesRead } = await fh.read(buf, 0, 512, 0);
      return hasBinaryMagicBytes(buf.subarray(0, bytesRead));
    } catch {
      return false;
    } finally {
      if (fh) {
        await fh.close().catch(() => undefined);
      }
    }
  }

  async function handleFile(fullPath: string, relPosix: string, stat: fs.Stats): Promise<void> {
    if (extSet) {
      const ext = path.extname(fullPath).toLowerCase();
      if (!extSet.has(ext)) return;
    } else if ((options.skipBinaryFiles ?? true) && isKnownBinaryExtension(fullPath)) {
      return;
    }

    if (stat.size > maxFileSizeBytes) {
      if (!extSet && (options.skipBinaryFiles ?? true) && (await isOversizedBinaryByMagic(fullPath))) {
        return;
      }
      diagnostics.push({
        file: relPosix,
        code: 'FILE_TOO_LARGE',
        message: `Skipped file exceeding ${maxFileSizeBytes} bytes (${stat.size} bytes)`,
      });
      return;
    }

    files.push(fullPath);
  }

  if (fs.existsSync(realRoot)) {
    visitedRealDirs.add(realRoot);
    await walkDir(realRoot);
  }

  return { files, diagnostics };
}

/**
 * Safely read a file within projectRoot, enforcing boundary and size limits.
 */
export function readFileSafe(
  filePath: string,
  projectRoot: string,
  maxBytes = DEFAULT_MAX_FILE_SIZE_BYTES
): SafeReadResult {
  try {
    const resolved = resolveWithinRoot(projectRoot, filePath);
    const stat = fs.lstatSync(resolved);
    if (stat.size > maxBytes) {
      return {
        ok: false,
        diagnostic: {
          file: path.relative(projectRoot, resolved).replace(/\\/g, '/'),
          code: 'FILE_TOO_LARGE',
          message: `File exceeds max size of ${maxBytes} bytes`,
        },
      };
    }
    const content = fs.readFileSync(resolved, 'utf-8');
    return { ok: true, content };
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
              : 'READ_ERROR',
        message: (err as Error).message,
      },
    };
  }
}
