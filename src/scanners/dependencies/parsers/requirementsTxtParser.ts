// src/scanners/dependencies/parsers/requirementsTxtParser.ts
// Static parser for Python requirements.txt manifests.
// Distinguishes exact pins (== / ===) from unresolved ranges (>=, ~=, unpinned)
// and unsupported VCS/URL/local editable dependencies without executing pip.

import { ManifestDependency, ParsedManifest } from '../types';
import { parsePep440 } from '../utils/versionUtils';

export function normalizePep503Name(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-');
}

const PIP_OPTION_PREFIXES = [
  '-r',
  '--requirement',
  '-c',
  '--constraint',
  '-i',
  '--index-url',
  '--extra-index-url',
  '-f',
  '--find-links',
  '--trusted-host',
  '--no-binary',
  '--only-binary',
  '--prefer-binary',
  '--require-hashes',
  '--pre',
  '--no-index',
  '--platform',
  '--python-version',
  '--implementation',
  '--abi',
];

function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) {
        return line.slice(0, i);
      }
    }
  }
  return line;
}

export function parseRequirementsTxt(
  content: string,
  filePath: string,
  relPath: string
): ParsedManifest {
  const rawLines = content.split(/\r\n|\r|\n/);
  const logicalLines: Array<{ text: string; line: number }> = [];

  let buffer = '';
  let startLine = 1;
  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const stripped = stripInlineComment(rawLines[i]).trimEnd();
    if (!buffer) startLine = lineNo;

    if (stripped.endsWith('\\')) {
      buffer += stripped.slice(0, -1).trimEnd() + ' ';
    } else {
      buffer += stripped;
      const trimmed = buffer.trim();
      if (trimmed) {
        logicalLines.push({ text: trimmed, line: startLine });
      }
      buffer = '';
    }
  }
  if (buffer.trim()) {
    logicalLines.push({ text: buffer.trim(), line: startLine });
  }

  const dependencies: ManifestDependency[] = [];

  for (const entry of logicalLines) {
    let line = entry.text;

    // Extract optional --hash=... before stripping options
    const hashMatch = line.match(/--hash=([^\s\\]+)/);
    const integrity = hashMatch ? hashMatch[1] : undefined;
    line = line.replace(/--hash=[^\s\\]+/g, '').trim();

    // Skip pure pip options (e.g., -r base.txt, --index-url ...)
    const lower = line.toLowerCase();
    if (PIP_OPTION_PREFIXES.some((opt) => lower === opt || lower.startsWith(`${opt} `) || lower.startsWith(`${opt}=`))) {
      continue;
    }

    // Editable / VCS / URL / local path dependencies -> mark unsupported without executing
    if (
      lower.startsWith('-e ') ||
      lower.startsWith('--editable') ||
      /^(?:git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:\/\/|\.\.?\/)/.test(lower) ||
      /\s@\s*(?:git\+|hg\+|svn\+|bzr\+|https?:\/\/|file:\/\/)/i.test(line)
    ) {
      const nameFromUrl = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*@/)?.[1] ?? line.slice(0, 64);
      dependencies.push({
        name: normalizePep503Name(nameFromUrl),
        declaredRange: line,
        scope: 'prod',
        unsupported: true,
        unsupportedReason: 'Editable, VCS, URL, or local path requirement is not supported for static OSV lookup.',
        line: entry.line,
      });
      continue;
    }

    // Strip environment markers (`; python_version < "3.11"`)
    const markerIdx = line.indexOf(';');
    if (markerIdx !== -1) {
      line = line.slice(0, markerIdx).trim();
    }
    if (!line) continue;

    // Match `<name>[extras]? <specifiers>?`
    const reqMatch = line.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$/
    );
    if (!reqMatch) {
      dependencies.push({
        name: line.slice(0, 64),
        declaredRange: entry.text,
        scope: 'prod',
        unsupported: true,
        unsupportedReason: 'Unrecognized requirement syntax.',
        line: entry.line,
      });
      continue;
    }

    const name = normalizePep503Name(reqMatch[1]);
    const spec = reqMatch[2].trim();

    // Check for exact version pin (`==1.2.3` or `===1.2.3`, excluding wildcards `==1.2.*`)
    const exactMatch = spec.match(/^={2,3}\s*([A-Za-z0-9.+!_-]+)$/);
    if (exactMatch && !exactMatch[1].includes('*') && parsePep440(exactMatch[1])) {
      dependencies.push({
        name,
        declaredRange: spec,
        scope: 'prod',
        resolvedVersion: exactMatch[1],
        isDirect: true,
        ...(integrity ? { integrity } : {}),
        line: entry.line,
      });
    } else {
      dependencies.push({
        name,
        declaredRange: spec || '*',
        scope: 'prod',
        isDirect: true,
        ...(integrity ? { integrity } : {}),
        line: entry.line,
      });
    }
  }

  return {
    ecosystem: 'pypi',
    filePath,
    relPath,
    dependencies,
  };
}
