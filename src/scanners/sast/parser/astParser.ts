// src/scanners/sast/parser/astParser.ts
// Babel AST parser wrapper with language detection, complexity budgets,
// minified-file guards, and explicit parse-error diagnostics.

import { parse, ParserPlugin } from '@babel/parser';
import traverse from '@babel/traverse';
import * as path from 'path';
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

function getPlugins(lang: SastLanguage): ParserPlugin[] {
  const base: ParserPlugin[] = [
    'decorators-legacy',
    'classProperties',
    'optionalChaining',
    'nullishCoalescingOperator',
    'importMeta',
    'dynamicImport',
    'exportDefaultFrom',
    'exportNamespaceFrom',
  ];
  if (lang === 'ts' || lang === 'tsx') base.push('typescript');
  else base.push('flow');
  if (lang === 'jsx' || lang === 'tsx') base.push('jsx');
  return base;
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
  config: SastScannerConfig = {}
): ParsedSastFile | null {
  const language = detectSastLanguage(filePath);
  if (!language) return null;

  if (config.languages && !config.languages.includes(language)) {
    return null;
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
  const maxNodes = config.maxAstNodes ?? DEFAULT_MAX_AST_NODES;
  const maxDepthAllowed = config.maxAstDepth ?? DEFAULT_MAX_AST_DEPTH;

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

  try {
    let currentDepth = 0;
    traverse(ast, {
      enter(nodePath) {
        nodeCount++;
        currentDepth++;
        if (currentDepth > maxDepth) maxDepth = currentDepth;
        if (nodeCount > maxNodes) {
          abortedByBudget = `AST node count exceeded budget (${maxNodes})`;
          nodePath.stop();
        } else if (currentDepth > maxDepthAllowed) {
          abortedByBudget = `AST depth exceeded budget (${maxDepthAllowed})`;
          nodePath.stop();
        }
      },
      exit() {
        currentDepth = Math.max(0, currentDepth - 1);
      },
    });
  } catch (err) {
    return {
      filePath,
      relPath,
      language,
      code,
      lines,
      ast: null,
      nodeCount,
      maxDepth,
      parseErrors: [...parseErrors, { line: 1, column: 0, message: (err as Error).message }],
      hasMaterialParseErrors: true,
    };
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
