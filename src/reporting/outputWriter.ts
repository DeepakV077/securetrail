// src/reporting/outputWriter.ts
// Safe, atomic report file writer with path-traversal, symlink, and overwrite protection.
//
// Policy:
// - Relative paths are resolved against baseDir (defaults to process.cwd()) and must remain within baseDir.
// - Absolute paths are rejected unless allowAbsolute: true is explicitly specified.
// - Symlinks in existing parent directories or at the target path are rejected.
// - Existing destination files are protected unless overwrite: true is explicitly specified.
// - Writes atomically via a sibling temporary file (mode 0o600) + rename, cleaning up on failure.

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { sanitizeErrorMessage } from '../utils/redaction/redactor';

export type OutputWriteErrorCode =
  | 'INVALID_PATH'
  | 'PATH_TRAVERSAL'
  | 'SYMLINK_NOT_ALLOWED'
  | 'FILE_EXISTS'
  | 'PERMISSION_DENIED'
  | 'WRITE_FAILED'
  | 'RENAME_FAILED';

export class OutputWriteError extends Error {
  public readonly code: OutputWriteErrorCode;

  constructor(code: OutputWriteErrorCode, message: string) {
    super(sanitizeErrorMessage(message));
    this.name = 'OutputWriteError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface WriteReportOptions {
  baseDir?: string;
  allowAbsolute?: boolean;
  overwrite?: boolean;
  createParentDirs?: boolean;
}

export interface WriteReportResult {
  writtenPath: string;
  bytesWritten: number;
}

function assertNoSymlinkInExistingChain(baseDir: string, targetPath: string): void {
  const rel = path.relative(baseDir, targetPath);
  const parts = rel ? rel.split(path.sep).filter(Boolean) : [];
  let current = baseDir;

  if (fs.existsSync(current)) {
    const baseStat = fs.lstatSync(current);
    if (baseStat.isSymbolicLink()) {
      throw new OutputWriteError('SYMLINK_NOT_ALLOWED', 'Base directory cannot be a symbolic link.');
    }
  }

  for (const part of parts) {
    current = path.join(current, part);
    if (fs.existsSync(current)) {
      const stat = fs.lstatSync(current);
      if (stat.isSymbolicLink()) {
        throw new OutputWriteError(
          'SYMLINK_NOT_ALLOWED',
          `Refusing to write through symbolic link: ${path.basename(current)}`
        );
      }
    }
  }
}

export async function writeReportSafely(
  content: string,
  destinationPath: string,
  options: WriteReportOptions = {}
): Promise<WriteReportResult> {
  if (!destinationPath || !destinationPath.trim() || destinationPath.includes('\0')) {
    throw new OutputWriteError('INVALID_PATH', 'Output destination path is empty or contains invalid characters.');
  }

  const baseDir = path.resolve(options.baseDir ?? process.cwd());
  const trimmed = destinationPath.trim();
  const isAbs = path.isAbsolute(trimmed);

  if (isAbs && !options.allowAbsolute) {
    throw new OutputWriteError(
      'PATH_TRAVERSAL',
      'Absolute output paths are disallowed unless allowAbsolute is explicitly enabled.'
    );
  }

  const resolvedTarget = isAbs ? path.resolve(trimmed) : path.resolve(baseDir, trimmed);

  if (!isAbs) {
    const rel = path.relative(baseDir, resolvedTarget);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new OutputWriteError(
        'PATH_TRAVERSAL',
        `Output path "${destinationPath}" escapes base directory.`
      );
    }
    assertNoSymlinkInExistingChain(baseDir, resolvedTarget);
  } else if (fs.existsSync(resolvedTarget)) {
    const stat = fs.lstatSync(resolvedTarget);
    if (stat.isSymbolicLink()) {
      throw new OutputWriteError('SYMLINK_NOT_ALLOWED', 'Target path is a symbolic link.');
    }
  }

  // Reject directory targets
  if (fs.existsSync(resolvedTarget)) {
    const stat = fs.lstatSync(resolvedTarget);
    if (stat.isDirectory()) {
      throw new OutputWriteError('INVALID_PATH', 'Output destination path is a directory.');
    }
    if (!options.overwrite) {
      throw new OutputWriteError(
        'FILE_EXISTS',
        `Output file already exists: ${path.basename(resolvedTarget)} (overwrite is disabled).`
      );
    }
  }

  const parentDir = path.dirname(resolvedTarget);
  if (!fs.existsSync(parentDir)) {
    if (options.createParentDirs ?? true) {
      try {
        await fs.promises.mkdir(parentDir, { recursive: true });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        throw new OutputWriteError(
          code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'WRITE_FAILED',
          `Failed to create output directory: ${(err as Error).message}`
        );
      }
    } else {
      throw new OutputWriteError('INVALID_PATH', 'Parent directory does not exist.');
    }
  }

  const tempName = `.securetrail-tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tempPath = path.join(parentDir, tempName);

  try {
    await fs.promises.writeFile(tempPath, content, { encoding: 'utf-8', mode: 0o600 });
  } catch (err) {
    await fs.promises.unlink(tempPath).catch(() => undefined);
    const code = (err as NodeJS.ErrnoException).code;
    throw new OutputWriteError(
      code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'WRITE_FAILED',
      `Failed to write temporary report file: ${(err as Error).message}`
    );
  }

  try {
    await fs.promises.rename(tempPath, resolvedTarget);
  } catch (err) {
    await fs.promises.unlink(tempPath).catch(() => undefined);
    const code = (err as NodeJS.ErrnoException).code;
    throw new OutputWriteError(
      code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'RENAME_FAILED',
      `Failed to finalize report file: ${(err as Error).message}`
    );
  }

  return {
    writtenPath: resolvedTarget,
    bytesWritten: Buffer.byteLength(content, 'utf-8'),
  };
}
