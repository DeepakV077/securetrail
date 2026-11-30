import * as fs from 'fs';
import * as path from 'path';
import { canonicalPathsEqual, readFileSafe, resolveCanonicalPath } from '../filesystem/safeFs';

export interface GitMetadata {
  workTree: string;
  gitDir: string;
  commonDir: string;
}

function requireOrdinaryPath(target: string, directory: boolean): void {
  const stat = fs.lstatSync(target);
  if (stat.isSymbolicLink() ||
      (directory ? !stat.isDirectory() : !stat.isFile()) ||
      !canonicalPathsEqual(target, fs.realpathSync.native(target))) {
    throw new Error('Unexpected Git metadata path');
  }
}

function optionalPath(target: string): boolean {
  return fs.lstatSync(target, { throwIfNoEntry: false }) !== undefined;
}

function readMetadata(target: string, maxBytes = 4096): string {
  requireOrdinaryPath(target, false);
  const result = readFileSafe(target, path.dirname(target), maxBytes);
  if (!result.ok || result.encoding !== 'utf-8' || result.content === undefined) {
    throw new Error('Invalid Git metadata file');
  }
  return result.content;
}

function readPointer(target: string, prefix = ''): string {
  const content = readMetadata(target).replace(/\r?\n$/, '');
  if (!content.startsWith(prefix) || /[\x00-\x1f]/.test(content) ||
      content.length <= prefix.length) {
    throw new Error('Invalid Git metadata pointer');
  }
  const reference = content.slice(prefix.length);
  const resolved = path.resolve(path.dirname(target), reference);
  if (process.platform === 'win32' && (resolved.startsWith('\\\\') ||
      /^[a-z]:[^/\\]/i.test(reference))) {
    throw new Error('Unsupported Git metadata path');
  }
  if (fs.lstatSync(resolved).isSymbolicLink()) {
    throw new Error('Git metadata pointers cannot target symbolic links');
  }
  return resolveCanonicalPath(resolved);
}

function inspectMetadataTree(directory: string, budget: { remaining: number }): void {
  requireOrdinaryPath(directory, true);
  const entries = fs.opendirSync(directory);
  try {
    let entry: fs.Dirent | null;
    while ((entry = entries.readSync()) !== null) {
      if (--budget.remaining < 0) throw new Error('Git metadata exceeds inspection budget');
      const target = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        inspectMetadataTree(target, budget);
      } else if (!entry.isFile() || !fs.lstatSync(target).isFile()) {
        throw new Error('Unexpected entry in Git metadata');
      }
    }
  } finally {
    entries.closeSync();
  }
}

/**
 * Accept a plain .git directory, or the conventional linked-worktree layout
 * with an exact commondir and a reciprocal gitdir pointer. Other external
 * metadata layouts require a separate operator trust mechanism.
 */
export function resolveGitMetadata(root: string): GitMetadata {
  const workTree = resolveCanonicalPath(root);
  const marker = path.join(workTree, '.git');
  let gitDir = marker;
  let commonDir = marker;
  if (fs.lstatSync(marker).isFile()) {
    gitDir = readPointer(marker, 'gitdir: ');
    const worktrees = path.dirname(gitDir);
    commonDir = path.dirname(worktrees);
    if (path.basename(worktrees) !== 'worktrees' || path.basename(commonDir) !== '.git') {
      throw new Error('Unsupported Git worktree metadata');
    }
    requireOrdinaryPath(gitDir, true);
    if (!canonicalPathsEqual(commonDir, readPointer(path.join(gitDir, 'commondir'))) ||
        !canonicalPathsEqual(marker, readPointer(path.join(gitDir, 'gitdir')))) {
      throw new Error('Unsupported Git worktree metadata');
    }
    requireOrdinaryPath(commonDir, true);
    requireOrdinaryPath(path.join(gitDir, 'HEAD'), false);
    requireOrdinaryPath(path.join(commonDir, 'HEAD'), false);
  } else {
    requireOrdinaryPath(marker, true);
    if (optionalPath(path.join(marker, 'commondir'))) {
      throw new Error('Unexpected Git common directory pointer');
    }
  }

  const budget = { remaining: 100_000 };
  for (const dir of new Set([gitDir, commonDir])) {
    for (const file of ['HEAD', 'index', 'shallow', 'packed-refs', 'info/exclude']) {
      const target = path.join(dir, file);
      if (optionalPath(target)) requireOrdinaryPath(target, false);
    }
    for (const subdir of ['objects', 'refs', 'logs', 'info', 'reftable']) {
      const target = path.join(dir, subdir);
      if (optionalPath(target)) inspectMetadataTree(target, budget);
    }
    const entries = fs.opendirSync(dir);
    try {
      let entry: fs.Dirent | null;
      while ((entry = entries.readSync()) !== null) {
        if (--budget.remaining < 0) throw new Error('Git metadata exceeds inspection budget');
        if (entry.name.startsWith('sharedindex.')) requireOrdinaryPath(path.join(dir, entry.name), false);
      }
    } finally {
      entries.closeSync();
    }
    for (const file of ['config', 'config.worktree']) {
      const target = path.join(dir, file);
      // Git's include and includeIf directives can read arbitrary external files.
      if (optionalPath(target) && /\[\s*include/i.test(readMetadata(target, 256 * 1024))) {
        throw new Error('Git configuration includes are unsupported');
      }
    }
    if (optionalPath(path.join(dir, 'objects', 'info', 'alternates'))) {
      throw new Error('Git object alternates are unsupported');
    }
  }
  return { workTree, gitDir, commonDir };
}
