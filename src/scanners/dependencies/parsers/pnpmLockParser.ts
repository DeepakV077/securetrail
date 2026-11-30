// src/scanners/dependencies/parsers/pnpmLockParser.ts
// Safe, indentation-aware parser for pnpm-lock.yaml (supports v5, v6, and v9).

import { LockfilePackage, ParsedLockfile } from '../types';

function unquote(s: string): string {
  const t = s.trim();
  if ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) {
    return t.slice(1, -1);
  }
  return t;
}

/**
 * Parse a pnpm package key into { name, version }:
 * - v5: /lodash/4.17.21 or /@babel/core/7.23.0
 * - v6: /lodash@4.17.21 or /@babel/core@7.23.0(peer@1.0.0)
 * - v9: lodash@4.17.21 or @babel/core@7.23.0
 */
function parsePnpmPackageKey(rawKey: string): { name: string; version: string } | null {
  let key = unquote(rawKey).replace(/:$/, '').trim();
  if (!key) return null;

  // Strip peer dependency suffix e.g. (@types/node@20.0.0)
  const parenIdx = key.indexOf('(');
  if (parenIdx !== -1) {
    key = key.slice(0, parenIdx);
  }

  if (key.startsWith('/')) {
    key = key.slice(1);
    // v6 uses '@' after package name, v5 uses '/' before version
    const atIdx = key.startsWith('@') ? key.indexOf('@', 1) : key.indexOf('@');
    if (atIdx !== -1) {
      const name = key.slice(0, atIdx);
      const version = key.slice(atIdx + 1).split('_')[0];
      return name && version ? { name, version } : null;
    }
    const lastSlash = key.lastIndexOf('/');
    if (lastSlash !== -1) {
      const name = key.slice(0, lastSlash);
      const version = key.slice(lastSlash + 1).split('_')[0];
      return name && version ? { name, version } : null;
    }
    return null;
  }

  // v9 format: pkg@1.2.3 or @scope/pkg@1.2.3
  const atIdx = key.startsWith('@') ? key.indexOf('@', 1) : key.indexOf('@');
  if (atIdx !== -1) {
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1).split('_')[0];
    return name && version ? { name, version } : null;
  }

  return null;
}

export function parsePnpmLock(
  content: string,
  filePath: string,
  relPath: string
): ParsedLockfile {
  const lines = content.split(/\r?\n/);
  let lockfileVersion = 'unknown';

  for (const raw of lines.slice(0, 20)) {
    const m = raw.match(/^lockfileVersion:\s*(.+)$/);
    if (m) {
      lockfileVersion = unquote(m[1].replace(/\s#.*$/, ''));
      break;
    }
  }

  if (lockfileVersion === 'unknown') {
    return {
      packageManager: 'pnpm',
      lockfileVersion,
      filePath,
      relPath,
      packages: [],
      malformed: true,
      error: `Missing lockfileVersion in ${relPath}`,
    };
  }

  const majorVer = parseInt(lockfileVersion.split('.')[0], 10);
  if (!/^\d+(?:\.\d+)*$/.test(lockfileVersion)) {
    return {
      packageManager: 'pnpm', lockfileVersion: 'unknown', filePath, relPath, packages: [],
      malformed: true, error: `Invalid lockfileVersion in ${relPath}`,
    };
  }
  if (Number.isNaN(majorVer) || majorVer < 5 || majorVer > 9) {
    return {
      packageManager: 'pnpm',
      lockfileVersion,
      filePath,
      relPath,
      packages: [],
      unsupported: true,
      error: `Unsupported pnpm lockfileVersion "${lockfileVersion}" in ${relPath}`,
    };
  }

  const packageMap = new Map<string, LockfilePackage>();
  let topSection: string | null = null;
  let currentKey: string | null = null;
  let subSection: 'dependencies' | 'optionalDependencies' | 'resolution' | null = null;

  for (const rawLine of lines) {
    if (!rawLine.trim() || rawLine.trim().startsWith('#')) continue;

    const indent = rawLine.length - rawLine.trimStart().length;
    const trimmed = rawLine.trim();

    if (indent === 0) {
      const packageSection = /^(?:packages|snapshots):\s*(.*)$/.exec(trimmed);
      const inlineValue = packageSection?.[1].replace(/(?:^|\s)#.*$/, '').trim();
      if (inlineValue && inlineValue !== '{}') {
        return {
          packageManager: 'pnpm', lockfileVersion, filePath, relPath, packages: [],
          unsupported: true, error: `Expected a block mapping for pnpm package inventory in ${relPath}`,
        };
      }
      topSection = trimmed.endsWith(':') ? trimmed.slice(0, -1) : null;
      if (inlineValue === '') topSection = trimmed.slice(0, trimmed.indexOf(':'));
      currentKey = null;
      subSection = null;
      continue;
    }

    if (topSection !== 'packages' && topSection !== 'snapshots') {
      continue;
    }

    // Package entry at indent 2
    if (indent === 2 && trimmed.endsWith(':')) {
      const parsed = parsePnpmPackageKey(trimmed);
      if (!parsed) {
        currentKey = null;
        continue;
      }
      const mapKey = `${parsed.name}@${parsed.version}`;
      currentKey = mapKey;
      subSection = null;
      if (!packageMap.has(mapKey)) {
        packageMap.set(mapKey, {
          name: parsed.name,
          version: parsed.version,
          dependencies: {},
          optionalDependencies: {},
        });
      }
      continue;
    }

    if (!currentKey) continue;
    const pkg = packageMap.get(currentKey)!;

    if (indent === 4) {
      if (trimmed === 'dependencies:') {
        subSection = 'dependencies';
        continue;
      }
      if (trimmed === 'optionalDependencies:') {
        subSection = 'optionalDependencies';
        continue;
      }
      if (trimmed.startsWith('resolution:')) {
        subSection = 'resolution';
        const inlineIntegrity = trimmed.match(/integrity:\s*([^\s,}]+)/);
        if (inlineIntegrity) pkg.integrity = unquote(inlineIntegrity[1]);
        continue;
      }
      subSection = null;

      if (trimmed.startsWith('dev:')) {
        pkg.dev = trimmed.slice(4).trim() === 'true';
      } else if (trimmed.startsWith('optional:')) {
        pkg.optional = trimmed.slice(9).trim() === 'true';
      } else if (trimmed.startsWith('deprecated:')) {
        pkg.deprecated = unquote(trimmed.slice(11));
      } else if (trimmed.startsWith('integrity:')) {
        pkg.integrity = unquote(trimmed.slice(10));
      }
      continue;
    }

    if (indent >= 6 && subSection) {
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx === -1) continue;
      const k = unquote(trimmed.slice(0, colonIdx));
      const v = unquote(trimmed.slice(colonIdx + 1));
      if (subSection === 'resolution' && k === 'integrity') {
        pkg.integrity = v;
      } else if (subSection === 'dependencies' && k && v) {
        pkg.dependencies[k] = v;
      } else if (subSection === 'optionalDependencies' && k && v) {
        pkg.optionalDependencies[k] = v;
      }
    }
  }

  return {
    packageManager: 'pnpm',
    lockfileVersion,
    filePath,
    relPath,
    packages: Array.from(packageMap.values()),
  };
}
