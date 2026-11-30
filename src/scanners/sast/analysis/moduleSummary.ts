// src/scanners/sast/analysis/moduleSummary.ts
// Lightweight cross-module import/export taint summary extraction and bounded
// fixpoint propagation with circular-import detection.

import traverse from '@babel/traverse';
import * as t from '@babel/types';
import * as path from 'path';
import {
  ModuleExportEntry,
  ModuleImportBinding,
  ModuleTaintSummary,
  ParsedSastFile,
} from '../types';
import { TaintTracker } from './taintTracker';

const MODULE_EXTENSIONS = [
  '',
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '/index.ts',
  '/index.tsx',
  '/index.js',
  '/index.jsx',
  '/index.mjs',
  '/index.cjs',
];

export const DEFAULT_MAX_MODULE_FIXPOINT_ITERATIONS = 12;

export function resolveModuleImportPath(
  fromFile: string,
  specifier: string,
  knownFiles: ReadonlySet<string>
): { resolvedPath: string | null; kind: ModuleImportBinding['kind'] } {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
    return { resolvedPath: null, kind: 'external' };
  }

  const baseDir = path.dirname(fromFile);
  const rawTarget = path.resolve(baseDir, specifier);

  // Also handle TypeScript ESM-style .js imports pointing to .ts/.tsx sources
  const strippedJs = rawTarget.replace(/\.(mjs|cjs|js)$/i, '');
  const candidates = new Set<string>();
  for (const ext of MODULE_EXTENSIONS) {
    candidates.add(path.normalize(rawTarget + ext));
    if (strippedJs !== rawTarget) {
      candidates.add(path.normalize(strippedJs + ext));
    }
  }

  for (const cand of candidates) {
    if (knownFiles.has(cand)) {
      return { resolvedPath: cand, kind: 'relative' };
    }
  }
  return { resolvedPath: null, kind: 'unresolved' };
}

export function extractModuleSummary(
  parsed: ParsedSastFile,
  knownFiles: ReadonlySet<string>
): ModuleTaintSummary {
  const imports: ModuleImportBinding[] = [];
  const exports = new Map<string, ModuleExportEntry>();
  const reExports: ModuleTaintSummary['reExports'] = [];
  const dynamicImports: ModuleTaintSummary['dynamicImports'] = [];

  if (!parsed.ast) {
    return {
      filePath: parsed.filePath,
      relPath: parsed.relPath,
      imports,
      exports,
      reExports,
      dynamicImports,
    };
  }

  const tracker = new TaintTracker(parsed.ast, { interprocedural: true });

  const registerExport = (name: string, exprOrId: t.Node | null | undefined) => {
    if (!exprOrId) return;
    const taint = tracker.evaluateNodeTaint(exprOrId, 'general');
    const fnSummary = t.isIdentifier(exprOrId)
      ? tracker.getFunctionSummaryByName(exprOrId.name)
      : null;
    if (taint || fnSummary) {
      exports.set(name, { taint, fnSummary });
    }
  };

  traverse(parsed.ast, {
    ImportDeclaration: (nodePath) => {
      const spec = nodePath.node.source.value;
      const { resolvedPath, kind } = resolveModuleImportPath(parsed.filePath, spec, knownFiles);
      for (const s of nodePath.node.specifiers) {
        if (t.isImportDefaultSpecifier(s)) {
          imports.push({
            localName: s.local.name,
            importedName: 'default',
            sourceSpecifier: spec,
            resolvedPath,
            kind,
          });
        } else if (t.isImportSpecifier(s)) {
          const importedName = t.isIdentifier(s.imported)
            ? s.imported.name
            : s.imported.value;
          imports.push({
            localName: s.local.name,
            importedName,
            sourceSpecifier: spec,
            resolvedPath,
            kind,
          });
        } else if (t.isImportNamespaceSpecifier(s)) {
          imports.push({
            localName: s.local.name,
            importedName: '*',
            sourceSpecifier: spec,
            resolvedPath,
            kind,
          });
        }
      }
    },
    Import: (nodePath) => {
      const parent = nodePath.parentPath?.node;
      if (t.isCallExpression(parent)) {
        const arg = parent.arguments[0];
        if (!t.isStringLiteral(arg)) {
          dynamicImports.push({
            line: nodePath.node.loc?.start.line ?? 1,
            kind: 'import',
          });
        }
      }
    },
    CallExpression: (nodePath) => {
      if (t.isIdentifier(nodePath.node.callee, { name: 'require' })) {
        const arg = nodePath.node.arguments[0];
        if (!t.isStringLiteral(arg)) {
          dynamicImports.push({
            line: nodePath.node.loc?.start.line ?? 1,
            kind: 'require',
          });
          return;
        }
        const { resolvedPath, kind } = resolveModuleImportPath(
          parsed.filePath,
          arg.value,
          knownFiles
        );
        const parent = nodePath.parentPath?.node;
        if (t.isVariableDeclarator(parent)) {
          if (t.isIdentifier(parent.id)) {
            imports.push({
              localName: parent.id.name,
              importedName: 'default',
              sourceSpecifier: arg.value,
              resolvedPath,
              kind,
            });
          } else if (t.isObjectPattern(parent.id)) {
            for (const prop of parent.id.properties) {
              if (t.isObjectProperty(prop) && t.isIdentifier(prop.key) && t.isIdentifier(prop.value)) {
                imports.push({
                  localName: prop.value.name,
                  importedName: prop.key.name,
                  sourceSpecifier: arg.value,
                  resolvedPath,
                  kind,
                });
              }
            }
          }
        }
      }
    },
    ExportNamedDeclaration: (nodePath) => {
      const node = nodePath.node;
      if (node.source) {
        const { resolvedPath } = resolveModuleImportPath(
          parsed.filePath,
          node.source.value,
          knownFiles
        );
        for (const spec of node.specifiers) {
          if (t.isExportSpecifier(spec)) {
            const expName = t.isIdentifier(spec.exported)
              ? spec.exported.name
              : spec.exported.value;
            reExports.push({
              exportedName: expName,
              importedName: spec.local.name,
              resolvedPath,
            });
          }
        }
        return;
      }

      if (node.declaration) {
        if (t.isFunctionDeclaration(node.declaration) && node.declaration.id) {
          const fnName = node.declaration.id.name;
          const fnSummary = tracker.getFunctionSummaryByName(fnName);
          exports.set(fnName, {
            taint: fnSummary?.returnsSource ?? null,
            fnSummary,
          });
        } else if (t.isVariableDeclaration(node.declaration)) {
          for (const decl of node.declaration.declarations) {
            if (t.isIdentifier(decl.id)) {
              registerExport(decl.id.name, decl.id);
            }
          }
        }
      }

      for (const spec of node.specifiers) {
        if (t.isExportSpecifier(spec)) {
          const expName = t.isIdentifier(spec.exported)
            ? spec.exported.name
            : spec.exported.value;
          registerExport(expName, spec.local);
        }
      }
    },
    ExportDefaultDeclaration: (nodePath) => {
      const decl = nodePath.node.declaration;
      if (t.isFunctionDeclaration(decl) && decl.id) {
        const fnSummary = tracker.getFunctionSummaryByName(decl.id.name);
        exports.set('default', {
          taint: fnSummary?.returnsSource ?? null,
          fnSummary,
        });
      } else {
        registerExport('default', decl);
      }
    },
    ExportAllDeclaration: (nodePath) => {
      const { resolvedPath } = resolveModuleImportPath(
        parsed.filePath,
        nodePath.node.source.value,
        knownFiles
      );
      reExports.push({
        exportedName: '*',
        importedName: '*',
        resolvedPath,
      });
    },
    AssignmentExpression: (nodePath) => {
      const { left, right } = nodePath.node;
      if (
        t.isMemberExpression(left) &&
        t.isIdentifier(left.object, { name: 'module' }) &&
        t.isIdentifier(left.property, { name: 'exports' })
      ) {
        if (t.isObjectExpression(right)) {
          for (const prop of right.properties) {
            if (t.isObjectProperty(prop) && t.isIdentifier(prop.key)) {
              registerExport(prop.key.name, prop.value);
            }
          }
        } else {
          registerExport('default', right);
        }
      } else if (
        t.isMemberExpression(left) &&
        t.isIdentifier(left.object, { name: 'exports' }) &&
        t.isIdentifier(left.property)
      ) {
        registerExport(left.property.name, right);
      }
    },
  });

  return {
    filePath: parsed.filePath,
    relPath: parsed.relPath,
    imports,
    exports,
    reExports,
    dynamicImports,
  };
}

export interface CrossModulePropagationResult {
  circularImports: string[];
  budgetExhausted: boolean;
  iterations: number;
}

function exportSignature(entry: ModuleExportEntry | undefined): string {
  if (!entry) return 'none';
  const tSig = entry.taint ? `${entry.taint.sourceName}@${entry.taint.sourceLine}` : 'clean';
  const fSig = entry.fnSummary
    ? `${entry.fnSummary.name}:${entry.fnSummary.taintedParamToReturn.join(',')}:${entry.fnSummary.returnsSource?.sourceName ?? ''}`
    : 'nofn';
  return `${tSig}|${fSig}`;
}

export function propagateCrossModuleSummaries(
  summaries: Map<string, ModuleTaintSummary>,
  parsedByFile: Map<string, ParsedSastFile>,
  maxIterations = DEFAULT_MAX_MODULE_FIXPOINT_ITERATIONS,
  abortSignal?: AbortSignal,
  deadlineAt?: number
): CrossModulePropagationResult {
  // Detect circular import edges via DFS
  const circularImports = new Set<string>();
  const color = new Map<string, 0 | 1 | 2>();
  const dfsCycle = (file: string) => {
    color.set(file, 1);
    const mod = summaries.get(file);
    if (mod) {
      for (const imp of mod.imports) {
        if (!imp.resolvedPath || !summaries.has(imp.resolvedPath)) continue;
        const c = color.get(imp.resolvedPath) ?? 0;
        if (c === 1) {
          circularImports.add(`${mod.relPath} -> ${summaries.get(imp.resolvedPath)!.relPath}`);
        } else if (c === 0) {
          dfsCycle(imp.resolvedPath);
        }
      }
    }
    color.set(file, 2);
  };
  for (const f of [...summaries.keys()].sort()) {
    if ((color.get(f) ?? 0) === 0) dfsCycle(f);
  }

  let changed = true;
  let iterations = 0;
  const sortedFiles = [...summaries.keys()].sort();

  while (changed && iterations < maxIterations) {
    if (abortSignal?.aborted || (deadlineAt !== undefined && Date.now() >= deadlineAt)) {
      return {
        circularImports: [...circularImports].sort(),
        budgetExhausted: true,
        iterations,
      };
    }

    changed = false;
    iterations++;

    for (const file of sortedFiles) {
      const mod = summaries.get(file)!;

      // 1. Propagate re-exports
      for (const re of mod.reExports) {
        if (!re.resolvedPath) continue;
        const target = summaries.get(re.resolvedPath);
        if (!target) continue;

        if (re.exportedName === '*') {
          for (const [k, entry] of target.exports.entries()) {
            if (k === 'default') continue;
            const prev = mod.exports.get(k);
            if (exportSignature(prev) !== exportSignature(entry)) {
              mod.exports.set(k, entry);
              changed = true;
            }
          }
        } else {
          const entry = target.exports.get(re.importedName);
          if (entry) {
            const prev = mod.exports.get(re.exportedName);
            if (exportSignature(prev) !== exportSignature(entry)) {
              mod.exports.set(re.exportedName, entry);
              changed = true;
            }
          }
        }
      }

      // 2. Re-evaluate module exports with imported taint & summaries
      const parsed = parsedByFile.get(file);
      if (!parsed || !parsed.ast) continue;
      if (mod.imports.length === 0) continue;

      const tracker = new TaintTracker(parsed.ast, {
        interprocedural: true,
        moduleSummary: mod,
        allModuleSummaries: summaries,
      });

      for (const [expName, prevEntry] of mod.exports.entries()) {
        if (prevEntry.fnSummary) {
          const updatedFn = tracker.getFunctionSummaryByName(prevEntry.fnSummary.name);
          if (updatedFn) {
            const updatedEntry: ModuleExportEntry = {
              taint: updatedFn.returnsSource ?? prevEntry.taint,
              fnSummary: updatedFn,
            };
            if (exportSignature(prevEntry) !== exportSignature(updatedEntry)) {
              mod.exports.set(expName, updatedEntry);
              changed = true;
            }
          }
        }
      }
    }
  }

  return {
    circularImports: [...circularImports].sort(),
    budgetExhausted: changed && iterations >= maxIterations,
    iterations,
  };
}
