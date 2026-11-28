// src/scanners/dependencies/parsers/packageLockParser.ts
// Safe parser for npm package-lock.json (supports v1, v2, and v3).

import { LockfilePackage, ParsedLockfile } from '../types';

function extractPackageNameFromNodeModulesKey(pkgKey: string): string | null {
  if (!pkgKey || pkgKey === '') return null;
  const marker = 'node_modules/';
  const lastIdx = pkgKey.lastIndexOf(marker);
  if (lastIdx === -1) return null;
  const name = pkgKey.slice(lastIdx + marker.length).trim();
  return name.length > 0 ? name : null;
}

function toStringRecord(val: unknown): Record<string, string> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

function parseV1Dependencies(
  depsObj: unknown,
  out: LockfilePackage[],
  depth = 0
): void {
  if (depth > 50 || !depsObj || typeof depsObj !== 'object' || Array.isArray(depsObj)) {
    return;
  }

  for (const [name, rawEntry] of Object.entries(depsObj as Record<string, unknown>)) {
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
    const entry = rawEntry as Record<string, unknown>;
    if (typeof entry.version !== 'string' || !entry.version) continue;

    out.push({
      name,
      version: entry.version,
      resolved: typeof entry.resolved === 'string' ? entry.resolved : undefined,
      integrity: typeof entry.integrity === 'string' ? entry.integrity : undefined,
      deprecated: typeof entry.deprecated === 'string' ? entry.deprecated : undefined,
      dependencies: toStringRecord(entry.requires),
      optionalDependencies: {},
      dev: entry.dev === true,
      optional: entry.optional === true,
    });

    if (entry.dependencies) {
      parseV1Dependencies(entry.dependencies, out, depth + 1);
    }
  }
}

export function parsePackageLock(
  content: string,
  filePath: string,
  relPath: string
): ParsedLockfile {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    return {
      packageManager: 'npm',
      lockfileVersion: 'unknown',
      filePath,
      relPath,
      packages: [],
      malformed: true,
      error: `Malformed JSON in ${relPath}: ${(err as Error).message}`,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      packageManager: 'npm',
      lockfileVersion: 'unknown',
      filePath,
      relPath,
      packages: [],
      malformed: true,
      error: `Invalid ${relPath}: root must be a JSON object`,
    };
  }

  const obj = parsed as Record<string, unknown>;
  const lockVer = typeof obj.lockfileVersion === 'number' ? obj.lockfileVersion : 1;

  if (lockVer < 1 || lockVer > 3) {
    return {
      packageManager: 'npm',
      lockfileVersion: String(lockVer),
      filePath,
      relPath,
      packages: [],
      unsupported: true,
      error: `Unsupported npm lockfileVersion ${lockVer} in ${relPath}`,
    };
  }

  const packages: LockfilePackage[] = [];

  if (lockVer >= 2 && obj.packages && typeof obj.packages === 'object' && !Array.isArray(obj.packages)) {
    for (const [pkgKey, rawEntry] of Object.entries(obj.packages as Record<string, unknown>)) {
      if (pkgKey === '') continue; // root project entry
      if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
      const entry = rawEntry as Record<string, unknown>;
      if (entry.link === true) continue; // workspace symlink

      const name =
        typeof entry.name === 'string' && entry.name.trim()
          ? entry.name.trim()
          : extractPackageNameFromNodeModulesKey(pkgKey);
      if (!name) continue;

      if (typeof entry.version !== 'string' || !entry.version) continue;

      packages.push({
        name,
        version: entry.version,
        resolved: typeof entry.resolved === 'string' ? entry.resolved : undefined,
        integrity: typeof entry.integrity === 'string' ? entry.integrity : undefined,
        deprecated: typeof entry.deprecated === 'string' ? entry.deprecated : undefined,
        dependencies: toStringRecord(entry.dependencies),
        optionalDependencies: toStringRecord(entry.optionalDependencies),
        dev: entry.dev === true,
        optional: entry.optional === true,
      });
    }
  } else if (obj.dependencies && typeof obj.dependencies === 'object') {
    parseV1Dependencies(obj.dependencies, packages);
  } else {
    return {
      packageManager: 'npm',
      lockfileVersion: String(lockVer),
      filePath,
      relPath,
      packages: [],
      malformed: true,
      error: `Invalid ${relPath}: missing packages or dependencies map`,
    };
  }

  return {
    packageManager: 'npm',
    lockfileVersion: String(lockVer),
    filePath,
    relPath,
    packages,
  };
}
