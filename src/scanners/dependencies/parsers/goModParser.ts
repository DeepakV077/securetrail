// src/scanners/dependencies/parsers/goModParser.ts
// Static parser for Go go.mod manifests and optional go.sum integrity hashes.
// Handles require blocks, // indirect classification, and replace directives.

import { ManifestDependency, ParsedManifest } from '../types';

export function parseGoSum(content: string): Map<string, string> {
  const hashes = new Map<string, string>();
  const lines = content.split(/\r\n|\r|\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    // Format: `<module> <version>[/go.mod] <h1:...>`
    const parts = line.split(/\s+/);
    if (parts.length < 3) continue;
    const mod = parts[0];
    const ver = parts[1].replace(/\/go\.mod$/, '');
    const hash = parts[2];
    if (hash.startsWith('h1:')) {
      const key = `${mod}@${ver}`;
      if (!hashes.has(key) || !parts[1].endsWith('/go.mod')) {
        hashes.set(key, hash);
      }
    }
  }
  return hashes;
}

export function parseGoMod(
  content: string,
  filePath: string,
  relPath: string,
  goSumHashes?: ReadonlyMap<string, string>
): ParsedManifest {
  const lines = content.split(/\r\n|\r|\n/);
  let moduleName: string | undefined;
  let inRequireBlock = false;
  let inReplaceBlock = false;
  let inExcludeBlock = false;

  const requires: Array<{
    name: string;
    version: string;
    indirect: boolean;
    line: number;
  }> = [];

  const replacements = new Map<
    string,
    { targetModule: string; targetVersion?: string; isLocal: boolean }
  >();

  const parseReplaceClause = (clause: string) => {
    const clean = clause.replace(/\/\/.*$/, '').trim();
    const arrowIdx = clean.indexOf('=>');
    if (arrowIdx === -1) return;
    const lhsParts = clean.slice(0, arrowIdx).trim().split(/\s+/);
    const rhsParts = clean.slice(arrowIdx + 2).trim().split(/\s+/);
    if (lhsParts.length === 0 || rhsParts.length === 0) return;

    const oldMod = lhsParts[0];
    const oldVer = lhsParts[1];
    const newTarget = rhsParts[0];
    const newVer = rhsParts[1];
    const isLocal =
      newTarget.startsWith('./') ||
      newTarget.startsWith('../') ||
      newTarget.startsWith('/') ||
      /^[A-Za-z]:[\\/]/.test(newTarget);

    const key = oldVer ? `${oldMod}@${oldVer}` : oldMod;
    replacements.set(key, {
      targetModule: newTarget,
      targetVersion: newVer,
      isLocal,
    });
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('//')) continue;

    if (inRequireBlock) {
      if (trimmed === ')') {
        inRequireBlock = false;
        continue;
      }
      const indirect = /\/\/\s*indirect\b/.test(trimmed);
      const clean = trimmed.replace(/\/\/.*$/, '').trim();
      const parts = clean.split(/\s+/);
      if (parts.length >= 2) {
        requires.push({ name: parts[0], version: parts[1], indirect, line: lineNo });
      }
      continue;
    }

    if (inReplaceBlock) {
      if (trimmed === ')') {
        inReplaceBlock = false;
        continue;
      }
      parseReplaceClause(trimmed);
      continue;
    }

    if (inExcludeBlock) {
      if (trimmed === ')') {
        inExcludeBlock = false;
      }
      continue;
    }

    if (trimmed.startsWith('module ')) {
      moduleName = trimmed.slice('module '.length).replace(/\/\/.*$/, '').trim();
    } else if (/^require\s*\($/.test(trimmed)) {
      inRequireBlock = true;
    } else if (trimmed.startsWith('require ')) {
      const indirect = /\/\/\s*indirect\b/.test(trimmed);
      const clean = trimmed.slice('require '.length).replace(/\/\/.*$/, '').trim();
      const parts = clean.split(/\s+/);
      if (parts.length >= 2) {
        requires.push({ name: parts[0], version: parts[1], indirect, line: lineNo });
      }
    } else if (/^replace\s*\($/.test(trimmed)) {
      inReplaceBlock = true;
    } else if (trimmed.startsWith('replace ')) {
      parseReplaceClause(trimmed.slice('replace '.length));
    } else if (/^exclude\s*\($/.test(trimmed)) {
      inExcludeBlock = true;
    }
  }

  const dependencies: ManifestDependency[] = [];
  for (const req of requires) {
    const rep =
      replacements.get(`${req.name}@${req.version}`) ?? replacements.get(req.name);

    if (rep?.isLocal) {
      dependencies.push({
        name: req.name,
        declaredRange: `${req.version} => ${rep.targetModule}`,
        scope: 'prod',
        isDirect: !req.indirect,
        unsupported: true,
        unsupportedReason: `Replaced with local path "${rep.targetModule}"; skipped OSV lookup.`,
        line: req.line,
      });
      continue;
    }

    const effName = rep ? rep.targetModule : req.name;
    const effVer = rep?.targetVersion ?? req.version;
    const integrity = goSumHashes?.get(`${effName}@${effVer}`);

    dependencies.push({
      name: effName,
      declaredRange: effVer,
      scope: 'prod',
      resolvedVersion: effVer,
      isDirect: !req.indirect,
      ...(integrity ? { integrity } : {}),
      line: req.line,
    });
  }

  return {
    ecosystem: 'go',
    filePath,
    relPath,
    name: moduleName,
    dependencies,
  };
}
