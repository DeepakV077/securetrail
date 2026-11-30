// src/reporting/outputWriter.ts
// Safe, atomic report file writer with path-traversal, symlink, and overwrite protection.
//
// Policy:
// - Relative paths are resolved against baseDir (defaults to process.cwd()) and must remain within baseDir.
// - Absolute paths are rejected unless allowAbsolute: true is explicitly specified.
// - Symlinks in existing parent directories or at the target path are rejected.
// - Existing destination files are protected unless overwrite: true is explicitly specified.
// - Publishes a private sibling temporary file by rename or an exclusive hard link.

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

  if (fs.lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()) {
    throw new OutputWriteError('SYMLINK_NOT_ALLOWED', 'Base directory cannot be a symbolic link.');
  }

  for (const part of parts) {
    current = path.join(current, part);
    const stat = fs.lstatSync(current, { throwIfNoEntry: false });
    if (stat) {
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
  const rel = path.relative(baseDir, resolvedTarget);
  const withinBase = rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
  if (!isAbs && (!rel || !withinBase)) {
    throw new OutputWriteError('PATH_TRAVERSAL', 'Output path escapes the base directory.');
  }
  const targetRoot = path.parse(resolvedTarget).root;
  if (process.platform === 'win32' && path.relative(targetRoot, resolvedTarget).split(path.sep).some(
    part => /[:<>|?*"]|[ .]$|^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)/i.test(part)
  )) {
    throw new OutputWriteError('INVALID_PATH', 'Output destination includes an invalid Windows path component.');
  }
  assertNoSymlinkInExistingChain(targetRoot, resolvedTarget);

  // Reject directory targets
  if (fs.existsSync(resolvedTarget)) {
    const stat = fs.lstatSync(resolvedTarget);
    if (!stat.isFile()) {
      throw new OutputWriteError('INVALID_PATH', 'Output destination must be a regular file.');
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
  assertNoSymlinkInExistingChain(targetRoot, resolvedTarget);
  const parentIdentity = fs.lstatSync(parentDir);
  const assertSameParent = (): void => {
    assertNoSymlinkInExistingChain(targetRoot, parentDir);
    const current = fs.lstatSync(parentDir);
    if (!current.isDirectory() || current.dev !== parentIdentity.dev || current.ino !== parentIdentity.ino) {
      throw new OutputWriteError('INVALID_PATH', 'Output directory changed during publication.');
    }
  };

  let tempIdentity: fs.Stats | undefined;
  const cleanupTempFile = async (): Promise<void> => {
    if (!tempIdentity) return;
    try {
      assertSameParent();
      const current = fs.lstatSync(tempPath);
      if (current.dev === tempIdentity.dev && current.ino === tempIdentity.ino && current.isFile()) {
        await fs.promises.unlink(tempPath);
      }
    } catch {
      // A changed namespace cannot safely be used to remove the temporary file.
    }
  };
  try {
    assertSameParent();
    const handle = await fs.promises.open(tempPath, 'wx', 0o600);
    try {
      tempIdentity = await handle.stat();
      assertSameParent();
      await handle.writeFile(content, 'utf-8');
    } finally {
      await handle.close();
    }
  } catch (err) {
    await cleanupTempFile();
    if (err instanceof OutputWriteError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    throw new OutputWriteError(
      code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'WRITE_FAILED',
      `Failed to write temporary report file: ${(err as Error).message}`
    );
  }

  try {
    assertSameParent();
    assertNoSymlinkInExistingChain(targetRoot, resolvedTarget);
    const currentTemp = fs.lstatSync(tempPath);
    if (!tempIdentity || !currentTemp.isFile() ||
        currentTemp.dev !== tempIdentity.dev || currentTemp.ino !== tempIdentity.ino) {
      throw new OutputWriteError('INVALID_PATH', 'Temporary report changed before publication.');
    }
    if (options.overwrite) {
      await fs.promises.rename(tempPath, resolvedTarget);
      tempIdentity = undefined;
    } else {
      await fs.promises.link(tempPath, resolvedTarget);
    }
  } catch (err) {
    if (err instanceof OutputWriteError) throw err;
    const code = (err as NodeJS.ErrnoException).code;
    throw new OutputWriteError(
      code === 'EEXIST' ? 'FILE_EXISTS'
        : code === 'EACCES' || code === 'EPERM' ? 'PERMISSION_DENIED' : 'RENAME_FAILED',
      `Failed to finalize report file: ${(err as Error).message}`
    );
  } finally {
    await cleanupTempFile();
  }

  return {
    writtenPath: resolvedTarget,
    bytesWritten: Buffer.byteLength(content, 'utf-8'),
  };
}
