// src/scanners/dependencies/utils/lockfileResolver.ts
// Workspace-aware lockfile resolution for single-package and monorepo layouts (npm, pnpm, yarn).

import * as path from 'path';
import { readFileSafe } from '../../../utils/filesystem/safeFs';
import { compilePathGlob } from '../../../utils/globMatcher';
import { PackageManager } from '../types';

export interface LockfileCandidate {
  filePath: string;
  pm: PackageManager;
  name: string;
}

export interface WorkspaceRootInfo {
  dir: string;
  patterns: string[] | null; // null => treat all descendants as members (e.g., pnpm-workspace.yaml without explicit list)
}

export interface LockfileResolution {
  selected?: LockfileCandidate;
  isSharedWorkspaceLockfile: boolean;
  isWorkspaceRootManifest?: boolean;
  workspaceRootDir?: string;
  ambiguousInDir?: LockfileCandidate[];
}

const LOCKFILE_PRIORITY: ReadonlyArray<{ name: string; pm: PackageManager }> = [
  { name: 'package-lock.json', pm: 'npm' },
  { name: 'pnpm-lock.yaml', pm: 'pnpm' },
  { name: 'yarn.lock', pm: 'yarn' },
];

export function isSupportedNodeLockfile(file: string): boolean {
  return LOCKFILE_PRIORITY.some(({ name }) => name === path.basename(file));
}

function workspaceGlob(pattern: string): (value: string) => boolean {
  const cleaned = pattern
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '');
  return compilePathGlob(cleaned);
}

function matchesWorkspacePatterns(relDirPosix: string, patterns: string[]): boolean {
  const positive = patterns.filter((p) => !p.startsWith('!') && p.trim().length > 0);
  const negative = patterns.filter((p) => p.startsWith('!')).map((p) => p.slice(1).trim());

  if (positive.length === 0) return true;
  const matchedPositive = positive.some((p) => workspaceGlob(p)(relDirPosix));
  if (!matchedPositive) return false;

  const matchedNegative = negative.some((p) => workspaceGlob(p)(relDirPosix));
  return !matchedNegative;
}

function readWorkspacePatternsFromPackageJson(pkgJsonPath: string, root: string): { isRoot: boolean; patterns: string[] | null } {
  try {
    const result = readFileSafe(pkgJsonPath, root);
    if (result.content === undefined) return { isRoot: false, patterns: null };
    const raw = JSON.parse(result.content) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { isRoot: false, patterns: null };
    }
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.workspaces)) {
      return {
        isRoot: true,
        patterns: obj.workspaces.filter((x): x is string => typeof x === 'string'),
      };
    }
    if (
      obj.workspaces &&
      typeof obj.workspaces === 'object' &&
      !Array.isArray(obj.workspaces) &&
      Array.isArray((obj.workspaces as Record<string, unknown>).packages)
    ) {
      return {
        isRoot: true,
        patterns: ((obj.workspaces as Record<string, unknown>).packages as unknown[]).filter(
          (x): x is string => typeof x === 'string'
        ),
      };
    }
    return { isRoot: false, patterns: null };
  } catch {
    return { isRoot: false, patterns: null };
  }
}

function readPnpmWorkspacePatterns(yamlPath: string, root: string): string[] | null {
  try {
    const { content } = readFileSafe(yamlPath, root);
    if (content === undefined) return null;
    const patterns: string[] = [];
    let inPackages = false;
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (/^packages\s*:/.test(line)) {
        inPackages = true;
        continue;
      }
      if (inPackages) {
        if (line.startsWith('-')) {
          const item = line
            .slice(1)
            .trim()
            .replace(/^['"]|['"]$/g, '');
          if (item) patterns.push(item);
        } else if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
          inPackages = false;
        }
      }
    }
    return patterns.length > 0 ? patterns : null;
  } catch {
    return null;
  }
}

export class WorkspaceLockfileResolver {
  private readonly lockfilesByDir = new Map<string, LockfileCandidate[]>();
  private readonly workspaceRoots = new Map<string, WorkspaceRootInfo>();
  private readonly absProjectRoot: string;

  constructor(projectRoot: string, files: readonly string[]) {
    this.absProjectRoot = path.resolve(projectRoot);
    const fileSet = new Set(files.map((f) => path.resolve(f)));

    // Index lockfiles by directory in deterministic priority order (npm > pnpm > yarn)
    const dirsWithFiles = new Set<string>();
    for (const absFile of fileSet) {
      const norm = absFile.replace(/\\/g, '/');
      if (norm.includes('/node_modules/')) continue;
      dirsWithFiles.add(path.dirname(absFile));
    }

    for (const dir of dirsWithFiles) {
      const found: LockfileCandidate[] = [];
      for (const spec of LOCKFILE_PRIORITY) {
        const candPath = path.resolve(path.join(dir, spec.name));
        if (fileSet.has(candPath)) {
          found.push({ filePath: candPath, pm: spec.pm, name: spec.name });
        }
      }
      if (found.length > 0) {
        this.lockfilesByDir.set(dir, found);
      }

      // Detect workspace roots via package.json ("workspaces") or pnpm-workspace.yaml
      const pkgJsonPath = path.resolve(path.join(dir, 'package.json'));
      const pnpmWsPath = path.resolve(path.join(dir, 'pnpm-workspace.yaml'));
      let isWsRoot = false;
      let patterns: string[] | null = null;

      if (fileSet.has(pkgJsonPath)) {
        const meta = readWorkspacePatternsFromPackageJson(pkgJsonPath, this.absProjectRoot);
        if (meta.isRoot) {
          isWsRoot = true;
          patterns = meta.patterns;
        }
      }
      if (fileSet.has(pnpmWsPath)) {
        isWsRoot = true;
        const pnpmPatterns = readPnpmWorkspacePatterns(pnpmWsPath, this.absProjectRoot);
        if (pnpmPatterns) patterns = pnpmPatterns;
      }

      if (isWsRoot) {
        this.workspaceRoots.set(dir, { dir, patterns });
      }
    }
  }

  resolveForManifest(manifestPath: string): LockfileResolution {
    const manifestDir = path.resolve(path.dirname(manifestPath));

    // 1. Sibling lockfile in the same directory always takes precedence
    const sibling = this.lockfilesByDir.get(manifestDir);
    if (sibling && sibling.length > 0) {
      return {
        selected: sibling[0],
        isSharedWorkspaceLockfile: false,
        isWorkspaceRootManifest: this.workspaceRoots.has(manifestDir),
        ...(sibling.length > 1 ? { ambiguousInDir: sibling } : {}),
      };
    }

    // 2. Walk up ancestor directories up to projectRoot to find nearest enclosing workspace root lockfile
    let current = path.dirname(manifestDir);
    while (true) {
      const relToProjectRoot = path.relative(this.absProjectRoot, current);
      if (relToProjectRoot.startsWith('..') || path.isAbsolute(relToProjectRoot)) {
        break;
      }

      const wsInfo = this.workspaceRoots.get(current);
      const ancLockfiles = this.lockfilesByDir.get(current);
      if (wsInfo && ancLockfiles && ancLockfiles.length > 0) {
        const relManifestDirPosix = path.relative(current, manifestDir).replace(/\\/g, '/');
        const isMember =
          wsInfo.patterns === null || matchesWorkspacePatterns(relManifestDirPosix, wsInfo.patterns);
        if (isMember) {
          return {
            selected: ancLockfiles[0],
            isSharedWorkspaceLockfile: true,
            workspaceRootDir: current,
            ...(ancLockfiles.length > 1 ? { ambiguousInDir: ancLockfiles } : {}),
          };
        }
      }

      if (current === this.absProjectRoot) break;
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }

    return { isSharedWorkspaceLockfile: false };
  }
}
