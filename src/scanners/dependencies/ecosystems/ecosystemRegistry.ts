// src/scanners/dependencies/ecosystems/ecosystemRegistry.ts
// Extensible ecosystem parser registry mapping manifest files to parsers,
// resolution semantics, and remediation guidance.

import * as path from 'path';
import { parseGoMod } from '../parsers/goModParser';
import { parsePackageJson } from '../parsers/packageJsonParser';
import { parseRequirementsTxt } from '../parsers/requirementsTxtParser';
import { DependencyEcosystem, PackageManager, ParsedManifest } from '../types';

export interface EcosystemAdapter {
  ecosystem: DependencyEcosystem;
  defaultPackageManager: PackageManager;
  requiresLockfileForExactResolution: boolean;
  matchesManifest(filePath: string): boolean;
  parseManifest(
    content: string,
    filePath: string,
    relPath: string,
    extraHashes?: ReadonlyMap<string, string>
  ): ParsedManifest;
  upgradeHint(pkgName: string, version: string): string;
}

const npmAdapter: EcosystemAdapter = {
  ecosystem: 'npm',
  defaultPackageManager: 'npm',
  requiresLockfileForExactResolution: true,
  matchesManifest(filePath: string): boolean {
    const norm = filePath.replace(/\\/g, '/');
    return path.basename(norm).toLowerCase() === 'package.json' && !norm.includes('/node_modules/');
  },
  parseManifest(content: string, filePath: string, relPath: string): ParsedManifest {
    const parsed = parsePackageJson(content, filePath, relPath);
    return { ...parsed, ecosystem: 'npm' };
  },
  upgradeHint(pkgName: string, version: string): string {
    return `Upgrade "${pkgName}" to >= ${version} and regenerate your lockfile (npm/pnpm/yarn).`;
  },
};

const pypiAdapter: EcosystemAdapter = {
  ecosystem: 'pypi',
  defaultPackageManager: 'pip',
  requiresLockfileForExactResolution: false,
  matchesManifest(filePath: string): boolean {
    const norm = filePath.replace(/\\/g, '/');
    if (norm.includes('/.venv/') || norm.includes('/venv/') || norm.includes('/site-packages/')) {
      return false;
    }
    const base = path.basename(norm).toLowerCase();
    return /^requirements(?:-[a-z0-9._-]+)?\.txt$/.test(base);
  },
  parseManifest(content: string, filePath: string, relPath: string): ParsedManifest {
    return parseRequirementsTxt(content, filePath, relPath);
  },
  upgradeHint(pkgName: string, version: string): string {
    return `Pin "${pkgName}==${version}" (or >= ${version}) in requirements.txt.`;
  },
};

const goAdapter: EcosystemAdapter = {
  ecosystem: 'go',
  defaultPackageManager: 'go',
  requiresLockfileForExactResolution: false,
  matchesManifest(filePath: string): boolean {
    const norm = filePath.replace(/\\/g, '/');
    if (norm.includes('/vendor/')) return false;
    return path.basename(norm).toLowerCase() === 'go.mod';
  },
  parseManifest(
    content: string,
    filePath: string,
    relPath: string,
    extraHashes?: ReadonlyMap<string, string>
  ): ParsedManifest {
    return parseGoMod(content, filePath, relPath, extraHashes);
  },
  upgradeHint(pkgName: string, version: string): string {
    return `Update "${pkgName}" to ${version} in go.mod (e.g. go get ${pkgName}@${version}).`;
  },
};

export const ECOSYSTEM_ADAPTERS: readonly EcosystemAdapter[] = [
  npmAdapter,
  pypiAdapter,
  goAdapter,
];

export function findEcosystemAdapterForManifest(filePath: string): EcosystemAdapter | null {
  for (const adapter of ECOSYSTEM_ADAPTERS) {
    if (adapter.matchesManifest(filePath)) return adapter;
  }
  return null;
}
