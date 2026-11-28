// src/scanners/dependencies/parsers/yarnLockParser.ts
// Safe parser for Yarn Classic (v1) and Yarn Berry (v2/v3/v4) lockfiles.

import { LockfilePackage, ParsedLockfile } from '../types';

function unquote(s: string): string {
  const t = s.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function extractNameFromYarnHeader(header: string): string | null {
  const firstSpec = unquote(header.replace(/:$/, '').split(',')[0].trim());
  if (!firstSpec) return null;

  // Berry format: @scope/pkg@npm:^1.0.0 or pkg@npm:^1.0.0
  // Classic format: @scope/pkg@^1.0.0 or pkg@^1.0.0
  const atIdx = firstSpec.startsWith('@') ? firstSpec.indexOf('@', 1) : firstSpec.indexOf('@');
  if (atIdx <= 0) return null;
  return firstSpec.slice(0, atIdx);
}

export function parseYarnLock(
  content: string,
  filePath: string,
  relPath: string
): ParsedLockfile {
  const lines = content.split(/\r?\n/);
  const isBerry = content.includes('__metadata:') || /version:\s*\d/.test(content);
  const lockfileVersion = isBerry ? 'berry' : '1';

  const packageMap = new Map<string, LockfilePackage>();
  let currentName: string | null = null;
  let currentEntry: Partial<LockfilePackage> | null = null;
  let inDeps = false;
  let inOptionalDeps = false;

  const flush = () => {
    if (currentName && currentEntry?.version) {
      const key = `${currentName}@${currentEntry.version}`;
      if (!packageMap.has(key)) {
        packageMap.set(key, {
          name: currentName,
          version: currentEntry.version,
          resolved: currentEntry.resolved,
          integrity: currentEntry.integrity,
          dependencies: currentEntry.dependencies ?? {},
          optionalDependencies: currentEntry.optionalDependencies ?? {},
        });
      }
    }
    currentName = null;
    currentEntry = null;
    inDeps = false;
    inOptionalDeps = false;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (!trimmed) flush();
      continue;
    }

    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      flush();
      if (trimmed === '__metadata:') {
        currentName = null;
        continue;
      }
      if (!trimmed.endsWith(':')) continue;
      currentName = extractNameFromYarnHeader(trimmed);
      if (currentName) {
        currentEntry = { dependencies: {}, optionalDependencies: {} };
      }
      continue;
    }

    if (!currentEntry) continue;

    if (indent === 2) {
      inDeps = false;
      inOptionalDeps = false;

      if (trimmed === 'dependencies:') {
        inDeps = true;
        continue;
      }
      if (trimmed === 'optionalDependencies:') {
        inOptionalDeps = true;
        continue;
      }

      // Classic: version "1.2.3" | Berry: version: 1.2.3
      const verMatch = trimmed.match(/^version:?\s+(.+)$/);
      if (verMatch) {
        currentEntry.version = unquote(verMatch[1]);
        continue;
      }
      const resMatch = trimmed.match(/^resolved:?\s+(.+)$/);
      if (resMatch) {
        currentEntry.resolved = unquote(resMatch[1]);
        continue;
      }
      const intMatch = trimmed.match(/^(?:integrity|checksum):?\s+(.+)$/);
      if (intMatch) {
        currentEntry.integrity = unquote(intMatch[1]);
        continue;
      }
      continue;
    }

    if (indent >= 4 && (inDeps || inOptionalDeps)) {
      // Classic: lodash "^4.17.21" | Berry: lodash: ^4.17.21
      const m = trimmed.match(/^([^\s:]+):?\s+(.+)$/);
      if (!m) continue;
      const depName = unquote(m[1]);
      const depRange = unquote(m[2]);
      if (inDeps) {
        currentEntry.dependencies![depName] = depRange;
      } else {
        currentEntry.optionalDependencies![depName] = depRange;
      }
    }
  }

  flush();

  const packages = Array.from(packageMap.values());
  if (packages.length === 0 && content.trim().length > 0 && !content.includes('__metadata:')) {
    return {
      packageManager: 'yarn',
      lockfileVersion,
      filePath,
      relPath,
      packages: [],
      malformed: true,
      error: `Could not parse any dependency entries from ${relPath}`,
    };
  }

  return {
    packageManager: 'yarn',
    lockfileVersion,
    filePath,
    relPath,
    packages,
  };
}
