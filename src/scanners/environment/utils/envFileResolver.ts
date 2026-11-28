// src/scanners/environment/utils/envFileResolver.ts
// Safe discovery and parsing of .env* files (supports export, quotes, multiline, escapes, comments).
// Never evaluates or executes environment file contents.

import * as path from 'path';
import { ScannerDiagnostic } from '../../../core/engine/scanContext';
import { normalizeRelativePath } from '../../../core/findings/fingerprint';
import { readFileSafe, walkFilesSafe } from '../../../utils/filesystem/safeFs';
import { EnvFileInfo, ParsedEnvEntry } from '../types';

const ENV_FILENAME_RE = /^\.env(?:\.[a-z0-9_.-]+)?$/i;

export function classifyEnvFileKind(basename: string): EnvFileInfo['kind'] {
  const lower = basename.toLowerCase();
  if (lower === '.env.example' || lower === '.env.sample' || lower === '.env.template') {
    return 'example';
  }
  if (lower.includes('production') || lower === '.env.prod') {
    return 'production';
  }
  if (lower.includes('development') || lower === '.env.dev') {
    return 'development';
  }
  if (lower.includes('test')) {
    return 'test';
  }
  if (lower.includes('local')) {
    return 'local';
  }
  return 'default';
}

function unescapeEnvValue(val: string, quoteChar: string): string {
  if (quoteChar === '"') {
    return val
      .replace(/\\n/g, '\n')
      .replace(/\\r/g, '\r')
      .replace(/\\t/g, '\t')
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  return val;
}

function stripInlineCommentUnquoted(val: string): string {
  const idx = val.indexOf(' #');
  return idx !== -1 ? val.slice(0, idx).trim() : val.trim();
}

/**
 * Parse .env content without evaluating expressions.
 * Supports KEY=val, export KEY=val, single/double quotes, multiline quoted values, escapes, and comments.
 */
export function parseEnvContent(content: string, filePath: string): {
  entries: ParsedEnvEntry[];
  duplicates: Array<{ key: string; lines: number[] }>;
} {
  const lines = content.split(/\r?\n/);
  const entries: ParsedEnvEntry[] = [];
  const lineMap = new Map<string, number[]>();

  let i = 0;
  while (i < lines.length) {
    const lineNum = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();

    if (!trimmed || trimmed.startsWith('#')) {
      i++;
      continue;
    }

    let hasExportPrefix = false;
    let body = trimmed;
    if (body.startsWith('export ')) {
      hasExportPrefix = true;
      body = body.slice(7).trim();
    }

    const eqIdx = body.indexOf('=');
    if (eqIdx === -1) {
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(body)) {
        entries.push({
          key: body,
          value: undefined,
          file: filePath,
          line: lineNum,
          hasExportPrefix,
          hasVariableReference: false,
        });
        lineMap.set(body, [...(lineMap.get(body) ?? []), lineNum]);
      }
      i++;
      continue;
    }

    const key = body.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      i++;
      continue;
    }

    let rawVal = body.slice(eqIdx + 1).trim();
    let finalVal = '';

    if (rawVal.startsWith('"') || rawVal.startsWith("'")) {
      const quote = rawVal[0];
      const afterOpen = rawVal.slice(1);

      // Find closing quote (not escaped for double quotes)
      let closed = false;
      let buf = '';
      let scan = afterOpen;
      let currentIdx = i;

      while (true) {
        let escaped = false;
        for (let c = 0; c < scan.length; c++) {
          const ch = scan[c];
          if (quote === '"' && !escaped && ch === '\\') {
            escaped = true;
            buf += ch;
            continue;
          }
          if (!escaped && ch === quote) {
            closed = true;
            break;
          }
          escaped = false;
          buf += ch;
        }
        if (closed || currentIdx + 1 >= lines.length) {
          i = currentIdx;
          break;
        }
        buf += '\n';
        currentIdx++;
        scan = lines[currentIdx];
      }

      finalVal = unescapeEnvValue(buf, quote);
    } else {
      finalVal = stripInlineCommentUnquoted(rawVal);
    }

    const hasVariableReference = /\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*/.test(
      finalVal
    );

    entries.push({
      key,
      value: finalVal,
      file: filePath,
      line: lineNum,
      hasExportPrefix,
      hasVariableReference,
    });
    lineMap.set(key, [...(lineMap.get(key) ?? []), lineNum]);
    i++;
  }

  const duplicates: Array<{ key: string; lines: number[] }> = [];
  for (const [key, occs] of lineMap.entries()) {
    if (occs.length > 1) {
      duplicates.push({ key, lines: occs });
    }
  }

  return { entries, duplicates };
}

/**
 * Safely discover and parse all .env* files in projectRoot.
 */
export async function discoverAndParseEnvFiles(
  projectRoot: string,
  excludeDirs: readonly string[],
  excludedEnvFiles: readonly string[],
  followSymlinks: boolean,
  maxFileSizeBytes: number,
  maxFiles: number,
  prewalkedFiles?: readonly string[]
): Promise<{
  envFiles: EnvFileInfo[];
  diagnostics: ScannerDiagnostic[];
  partial: boolean;
}> {
  const diagnostics: ScannerDiagnostic[] = [];
  let partial = false;

  let allFiles = prewalkedFiles ? [...prewalkedFiles] : undefined;
  if (!allFiles) {
    const walk = await walkFilesSafe(projectRoot, {
      excludeDirs,
      followSymlinks,
      maxFileSizeBytes,
      maxFiles,
    });
    allFiles = walk.files;
    for (const d of walk.diagnostics) {
      diagnostics.push({
        level: d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' ? 'error' : 'warning',
        message: d.message,
        file: d.file,
        code: d.code,
      });
      if (d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' || d.code === 'MAX_FILES_REACHED') {
        partial = true;
      }
    }
  }

  const excludedSet = new Set(excludedEnvFiles.map((f) => f.toLowerCase()));
  const envFiles: EnvFileInfo[] = [];

  for (const filePath of allFiles) {
    const basename = path.basename(filePath);
    if (!ENV_FILENAME_RE.test(basename)) continue;

    const relPath = normalizeRelativePath(projectRoot, filePath);
    if (excludedSet.has(basename.toLowerCase()) || excludedSet.has(relPath.toLowerCase())) {
      continue;
    }

    const readRes = readFileSafe(filePath, projectRoot, maxFileSizeBytes);
    if (!readRes.ok || readRes.content === undefined) {
      if (readRes.diagnostic) {
        diagnostics.push({
          level:
            readRes.diagnostic.code === 'PERMISSION_DENIED' ||
            readRes.diagnostic.code === 'READ_ERROR'
              ? 'error'
              : 'warning',
          message: readRes.diagnostic.message,
          file: readRes.diagnostic.file,
          code: readRes.diagnostic.code,
        });
        if (
          readRes.diagnostic.code === 'PERMISSION_DENIED' ||
          readRes.diagnostic.code === 'READ_ERROR'
        ) {
          partial = true;
        }
      }
      continue;
    }

    const { entries, duplicates } = parseEnvContent(readRes.content, filePath);
    envFiles.push({
      filePath,
      relPath,
      basename,
      kind: classifyEnvFileKind(basename),
      entries,
      duplicates,
    });
  }

  return { envFiles, diagnostics, partial };
}
