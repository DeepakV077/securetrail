// src/scanners/sast/parser/astParser.ts
// Babel AST parser wrapper with language detection, complexity budgets,
// minified-file guards, and explicit parse-error diagnostics.

import { parse, ParserPlugin } from '@babel/parser';
import * as t from '@babel/types';
import * as path from 'path';
import { ScanSharedCache } from '../../../core/engine/scanContext';
import { ParseErrorInfo, ParsedSastFile, SastLanguage, SastScannerConfig } from '../types';

export const DEFAULT_MAX_AST_NODES = 50_000;
export const DEFAULT_MAX_AST_DEPTH = 120;
const MINIFIED_LINE_THRESHOLD = 4096;

export function detectSastLanguage(filePath: string): SastLanguage | null {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('.d.ts')) return null;
  const ext = path.extname(lower);
  switch (ext) {
    case '.js':
    case '.mjs':
    case '.cjs':
      return 'js';
    case '.jsx':
      return 'jsx';
    case '.ts':
      return 'ts';
    case '.tsx':
      return 'tsx';
    default:
      return null;
  }
}

const BASE_PLUGINS: readonly ParserPlugin[] = [
  'decorators-legacy',
  'classProperties',
  'optionalChaining',
  'nullishCoalescingOperator',
  'importMeta',
  'dynamicImport',
  'exportDefaultFrom',
  'exportNamespaceFrom',
];

const PLUGIN_CACHE: Record<SastLanguage, ParserPlugin[]> = {
  js: [...BASE_PLUGINS, 'flow'],
  jsx: [...BASE_PLUGINS, 'flow', 'jsx'],
  ts: [...BASE_PLUGINS, 'typescript'],
  tsx: [...BASE_PLUGINS, 'typescript', 'jsx'],
};

function getPlugins(lang: SastLanguage): ParserPlugin[] {
  return PLUGIN_CACHE[lang];
}

function isLikelyMinified(lines: readonly string[]): boolean {
  if (lines.length <= 3 && lines.some((l) => l.length > MINIFIED_LINE_THRESHOLD)) {
    return true;
  }
  return false;
}

export function parseSastFile(
  filePath: string,
  relPath: string,
  code: string,
  config: SastScannerConfig = {},
  sharedCache?: ScanSharedCache,
  languageOverride?: SastLanguage
): ParsedSastFile | null {
  const language = languageOverride ?? detectSastLanguage(filePath);
  if (!language) return null;

  if (config.languages && !config.languages.includes(language)) {
    return null;
  }

  const maxNodes = config.maxAstNodes ?? DEFAULT_MAX_AST_NODES;
  const maxDepthAllowed = config.maxAstDepth ?? DEFAULT_MAX_AST_DEPTH;

  const cached = sharedCache?.astCache.get(filePath);
  if (cached && cached.ast) {
    let abortedByBudget: string | undefined;
    if (cached.nodeCount > maxNodes) {
      abortedByBudget = `AST node count exceeded budget (${maxNodes})`;
    } else if (cached.maxDepth > maxDepthAllowed) {
      abortedByBudget = `AST depth exceeded budget (${maxDepthAllowed})`;
    }
    return {
      filePath,
      relPath,
      language,
      code,
      lines: cached.lines,
      ast: abortedByBudget ? null : (cached.ast as t.File),
      nodeCount: cached.nodeCount,
      maxDepth: cached.maxDepth,
      parseErrors: cached.parseErrors,
      hasMaterialParseErrors: cached.hasMaterialParseErrors,
      abortedByBudget,
    };
  }

  const lines = code.split(/\r?\n/);
  if (isLikelyMinified(lines)) {
    return {
      filePath,
      relPath,
      language,
      code,
      lines,
      ast: null,
      nodeCount: 0,
      maxDepth: 0,
      parseErrors: [],
      hasMaterialParseErrors: false,
      abortedByBudget: 'Skipped likely minified or bundled file',
    };
  }

  const plugins = getPlugins(language);

  let ast;
  try {
    ast = parse(code, {
      sourceType: 'unambiguous',
      plugins,
      errorRecovery: true,
    });
  } catch (err) {
    return {
      filePath,
      relPath,
      language,
      code,
      lines,
      ast: null,
      nodeCount: 0,
      maxDepth: 0,
      parseErrors: [{ line: 1, column: 0, message: (err as Error).message }],
      hasMaterialParseErrors: true,
    };
  }

  const rawErrors = ((ast as unknown as { errors?: Array<{ loc?: { line?: number; column?: number }; message?: string }> }).errors ?? []);
  const parseErrors: ParseErrorInfo[] = rawErrors.map((e) => ({
    line: e.loc?.line ?? 1,
    column: e.loc?.column ?? 0,
    message: e.message ?? 'Syntax error',
  }));

  let nodeCount = 0;
  let maxDepth = 0;
  let abortedByBudget: string | undefined;

  const visitNode = (node: unknown, depth: number): void => {
    if (abortedByBudget || !node || typeof node !== 'object') return;
    const obj = node as Record<string, unknown>;
    if (typeof obj.type === 'string') {
      nodeCount++;
      if (depth > maxDepth) maxDepth = depth;
      if (nodeCount > maxNodes) {
        abortedByBudget = `AST node count exceeded budget (${maxNodes})`;
        return;
      }
      if (depth > maxDepthAllowed) {
        abortedByBudget = `AST depth exceeded budget (${maxDepthAllowed})`;
        return;
      }
    }
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end' || key === 'extra' || key === 'leadingComments' || key === 'trailingComments' || key === 'innerComments') {
        continue;
      }
      const val = obj[key];
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) {
          visitNode(val[i], depth + 1);
          if (abortedByBudget) return;
        }
      } else if (val && typeof val === 'object') {
        visitNode(val, depth + 1);
        if (abortedByBudget) return;
      }
    }
  };

  visitNode((ast as unknown as { program?: unknown }).program ?? ast, 1);

  if (!abortedByBudget && sharedCache) {
    if (sharedCache.astCache.size >= sharedCache.maxAstCacheEntries) {
      const oldest = sharedCache.astCache.keys().next().value;
      if (oldest !== undefined) sharedCache.astCache.delete(oldest);
    }
    sharedCache.astCache.set(filePath, {
      ast,
      lines,
      nodeCount,
      maxDepth,
      parseErrors,
      hasMaterialParseErrors: parseErrors.length > 0,
    });
  }

  return {
    filePath,
    relPath,
    language,
    code,
    lines,
    ast: abortedByBudget ? null : ast,
    nodeCount,
    maxDepth,
    parseErrors,
    hasMaterialParseErrors: parseErrors.length > 0,
    abortedByBudget,
  };
}
