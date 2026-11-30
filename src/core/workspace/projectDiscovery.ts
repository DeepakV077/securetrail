// src/core/workspace/projectDiscovery.ts
// Discovers project boundaries in single-package repositories and monorepos
// (backend/frontend pairs, npm/yarn workspaces, nested packages).

import * as path from 'path';
import { normalizeRelativePath } from '../findings/fingerprint';
import { readFileSafe, resolveCanonicalPath, resolveWithinRoot } from '../../utils/filesystem/safeFs';

export interface ProjectScope {
  projectRoot: string;
  relRoot: string;
  name: string;
  isWorkspaceRoot: boolean;
  files: string[];
}

function readPackageMeta(manifestPath: string, root: string): { name?: string; hasWorkspaces: boolean } {
  try {
    const result = readFileSafe(manifestPath, root);
    if (result.content === undefined) return { hasWorkspaces: false };
    const raw = JSON.parse(result.content) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      return { hasWorkspaces: false };
    }
    const obj = raw as Record<string, unknown>;
    const hasWorkspaces = Boolean(
      Array.isArray(obj.workspaces) ||
        (obj.workspaces &&
          typeof obj.workspaces === 'object' &&
          Array.isArray((obj.workspaces as Record<string, unknown>).packages))
    );
    return {
      name: typeof obj.name === 'string' && obj.name.trim() ? obj.name.trim() : undefined,
      hasWorkspaces,
    };
  } catch {
    return { hasWorkspaces: false };
  }
}

/**
 * Partition scanned files into distinct project scopes based on package.json boundaries.
 * Each file is assigned to its deepest enclosing package.json directory so frontend/backend
 * or workspace packages never leak env references or .env files across boundaries.
 */
export function discoverProjects(
  root: string,
  candidateFiles: readonly string[]
): ProjectScope[] {
  const dirCache = new Map<string, string>();
  const absRoot = resolveCanonicalPath(root, dirCache);
  const canonicalizeFile = (filePath: string): string => {
    const abs = path.resolve(filePath);
    const parent = resolveCanonicalPath(path.dirname(abs), dirCache);
    return path.join(parent, path.basename(abs));
  };

  const manifestDirs = new Map<string, { name?: string; hasWorkspaces: boolean }>();
  for (const filePath of candidateFiles) {
    if (path.basename(filePath).toLowerCase() !== 'package.json') continue;
    const norm = filePath.replace(/\\/g, '/');
    if (norm.includes('/node_modules/')) continue;

    try {
      const manifest = resolveWithinRoot(absRoot, filePath);
      manifestDirs.set(path.dirname(manifest), readPackageMeta(manifest, absRoot));
    } catch {
      // Out-of-scope manifests cannot establish project boundaries.
    }
  }

  // Single-project or no-package.json repository
  if (manifestDirs.size <= 1) {
    const onlyEntry = Array.from(manifestDirs.entries())[0];
    return [
      {
        projectRoot: absRoot,
        relRoot: '.',
        name: onlyEntry?.[1].name ?? path.basename(absRoot),
        isWorkspaceRoot: false,
        files: [...candidateFiles],
      },
    ];
  }

  // Sort deepest paths first so each file maps to its nearest enclosing project root
  const sortedRoots = Array.from(manifestDirs.keys()).sort((a, b) => {
    const depthDiff = b.split(/[\\/]/).length - a.split(/[\\/]/).length;
    return depthDiff !== 0 ? depthDiff : a.localeCompare(b);
  });

  const filesByScope = new Map<string, string[]>();
  for (const r of sortedRoots) filesByScope.set(r, []);

  for (const filePath of candidateFiles) {
    const absFile = canonicalizeFile(filePath);
    const owner = sortedRoots.find((projDir) => {
      const rel = path.relative(projDir, absFile);
      return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
    });
    if (owner) {
      filesByScope.get(owner)!.push(filePath);
    } else {
      // Fallback to top-level root if file is outside sub-packages
      if (!filesByScope.has(absRoot)) filesByScope.set(absRoot, []);
      filesByScope.get(absRoot)!.push(filePath);
    }
  }

  const scopes: ProjectScope[] = [];
  for (const [projDir, scopedFiles] of filesByScope.entries()) {
    const meta = manifestDirs.get(projDir);
    const isTopWorkspaceRoot =
      path.resolve(projDir) === absRoot &&
      Boolean(meta?.hasWorkspaces) &&
      sortedRoots.length > 1;

    // Skip an empty workspace root that only wraps sub-packages (no own source or .env files)
    const hasOwnEnvOrCode = scopedFiles.some((f) => {
      const base = path.basename(f).toLowerCase();
      const ext = path.extname(f).toLowerCase();
      return (
        base.startsWith('.env') ||
        ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'].includes(ext)
      );
    });
    if (isTopWorkspaceRoot && !hasOwnEnvOrCode) {
      continue;
    }

    const relRoot =
      path.resolve(projDir) === absRoot
        ? '.'
        : normalizeRelativePath(absRoot, projDir);

    scopes.push({
      projectRoot: projDir,
      relRoot,
      name: meta?.name ?? (relRoot === '.' ? path.basename(absRoot) : relRoot),
      isWorkspaceRoot: isTopWorkspaceRoot,
      files: scopedFiles,
    });
  }

  // Sort deterministically by relRoot
  scopes.sort((a, b) => a.relRoot.localeCompare(b.relRoot));

  return scopes.length > 0
    ? scopes
    : [
        {
          projectRoot: absRoot,
          relRoot: '.',
          name: path.basename(absRoot),
          isWorkspaceRoot: false,
          files: [...candidateFiles],
        },
      ];
}
