// src/scanners/sast/analysis/taintTracker.ts
// Scope-aware, bounded fixpoint taint tracker with multi-hop propagation,
// alias tracking, interprocedural function summaries, and cross-module support.

import traverse, { Binding, NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import {
  FunctionSummary,
  ModuleTaintSummary,
  SastCategory,
  TaintAnalysisDiagnostics,
  TaintInfo,
  TaintLabel,
} from '../types';
import { evaluateCallSanitizer } from './sanitizers';
import { identifyTaintSource } from './sources';

const DEFAULT_MAX_CALL_DEPTH = 3;
const DEFAULT_MAX_FIXPOINT_ITERATIONS = 16;
const SINK_CATEGORIES: readonly SastCategory[] = [
  'injection',
  'xss',
  'redirect',
  'ssrf',
  'path-traversal',
];

interface FnNodeEntry {
  key: string;
  name: string;
  params: string[];
  paramKeys: string[];
  body: t.BlockStatement | t.Expression;
}

export interface TaintTrackerOptions {
  interprocedural?: boolean;
  maxCallDepth?: number;
  maxFixpointIterations?: number;
  moduleSummary?: ModuleTaintSummary;
  allModuleSummaries?: Map<string, ModuleTaintSummary>;
}

function taintSignature(info: TaintInfo | null | undefined): string {
  if (!info || !info.tainted) return 'clean';
  const san = info.sanitizedCategories ? [...info.sanitizedCategories].sort().join(',') : '';
  return `${info.sourceName}@${info.sourceLine}|${info.labels.join(',')}|${san}|${info.propagationPath.join('>')}`;
}

function unwrapExpression(node: t.Expression | t.PrivateName): t.Expression | t.PrivateName {
  let curr: t.Node = node;
  while (
    t.isTSAsExpression(curr) ||
    t.isTSTypeAssertion(curr) ||
    t.isTSSatisfiesExpression(curr) ||
    t.isTSNonNullExpression(curr) ||
    t.isTypeCastExpression(curr) ||
    t.isParenthesizedExpression(curr)
  ) {
    curr = curr.expression;
  }
  return curr as t.Expression | t.PrivateName;
}

function extractParamName(param: t.Node): string {
  if (t.isIdentifier(param)) return param.name;
  if (t.isAssignmentPattern(param) && t.isIdentifier(param.left)) return param.left.name;
  if (t.isRestElement(param) && t.isIdentifier(param.argument)) return param.argument.name;
  return '';
}

export class TaintTracker {
  private readonly ast: t.File;
  private readonly taintedBindings = new Map<string, TaintInfo>();
  private readonly functionSummaries = new Map<string, FunctionSummary>();
  private readonly importedFunctionSummaries = new Map<string, FunctionSummary>();
  private readonly idToBindingKey = new WeakMap<t.Identifier, string>();
  private readonly bindingIds = new WeakMap<Binding, number>();
  private nextBindingId = 1;

  private readonly interprocedural: boolean;
  private readonly maxCallDepth: number;
  private readonly maxFixpointIterations: number;
  private readonly moduleSummary?: ModuleTaintSummary;
  private readonly allModuleSummaries?: Map<string, ModuleTaintSummary>;

  private fixpointIterations = 0;
  private budgetExhausted = false;
  private callDepthTruncated = false;
  private readonly unsupportedConstructs = new Set<string>();

  constructor(ast: t.File, options?: TaintTrackerOptions) {
    this.ast = ast;
    this.interprocedural = options?.interprocedural ?? true;
    this.maxCallDepth = Math.max(0, options?.maxCallDepth ?? DEFAULT_MAX_CALL_DEPTH);
    this.maxFixpointIterations = Math.max(
      2,
      options?.maxFixpointIterations ?? DEFAULT_MAX_FIXPOINT_ITERATIONS
    );
    this.moduleSummary = options?.moduleSummary;
    this.allModuleSummaries = options?.allModuleSummaries;

    this.indexBindingsAndConstructs();
    this.seedCrossModuleImports();

    if (this.interprocedural && this.maxCallDepth > 0) {
      this.buildFunctionSummaries();
    }
    this.collectVariableTaintFixpoint();
  }

  public getAnalysisDiagnostics(): TaintAnalysisDiagnostics {
    return {
      fixpointIterations: this.fixpointIterations,
      budgetExhausted: this.budgetExhausted,
      callDepthTruncated: this.callDepthTruncated,
      unsupportedConstructs: [...this.unsupportedConstructs].sort(),
    };
  }

  public getFunctionSummaryByName(name: string): FunctionSummary | null {
    // Prefer exact local summary if unique or first match
    for (const summary of this.functionSummaries.values()) {
      if (summary.name === name) return summary;
    }
    return this.importedFunctionSummaries.get(name) ?? null;
  }

  private getOrCreateBindingKey(binding: Binding | undefined, fallbackName: string): string {
    if (!binding) return `g:${fallbackName}`;
    let id = this.bindingIds.get(binding);
    if (id === undefined) {
      id = this.nextBindingId++;
      this.bindingIds.set(binding, id);
    }
    return `b:${id}:${fallbackName}`;
  }

  private resolveIdKey(node: t.Identifier, scope?: NodePath['scope']): string {
    const cached = this.idToBindingKey.get(node);
    if (cached) return cached;
    if (scope) {
      const binding = scope.getBinding(node.name);
      const key = this.getOrCreateBindingKey(binding, node.name);
      this.idToBindingKey.set(node, key);
      return key;
    }
    return `g:${node.name}`;
  }

  private indexBindingsAndConstructs(): void {
    traverse(this.ast, {
      Identifier: (nodePath) => {
        const name = nodePath.node.name;
        const binding = nodePath.scope.getBinding(name);
        const key = this.getOrCreateBindingKey(binding, name);
        this.idToBindingKey.set(nodePath.node, key);
      },
      AssignmentExpression: (nodePath) => {
        if (t.isMemberExpression(nodePath.node.left) && nodePath.node.left.computed) {
          const prop = nodePath.node.left.property;
          if (!t.isStringLiteral(prop) && !t.isNumericLiteral(prop)) {
            this.unsupportedConstructs.add('computed-property-write');
          }
        }
      },
      CallExpression: (nodePath) => {
        const callee = nodePath.node.callee;
        if (t.isIdentifier(callee) && callee.name === 'eval') {
          this.unsupportedConstructs.add('dynamic-eval');
        }
      },
    });
  }

  private seedCrossModuleImports(): void {
    if (!this.moduleSummary || !this.allModuleSummaries) return;

    const importedByLocalName = new Map<string, { taint: TaintInfo | null; fnSummary: FunctionSummary | null }>();
    for (const imp of this.moduleSummary.imports) {
      if (imp.kind !== 'relative' || !imp.resolvedPath) continue;
      const targetMod = this.allModuleSummaries.get(imp.resolvedPath);
      if (!targetMod) continue;

      const exportEntry = targetMod.exports.get(imp.importedName);
      if (!exportEntry) continue;
      importedByLocalName.set(imp.localName, {
        taint: exportEntry.taint,
        fnSummary: exportEntry.fnSummary,
      });
    }

    if (importedByLocalName.size === 0) return;

    // Bind imported local names to their exact AST binding keys in program scope
    traverse(this.ast, {
      Program: (programPath) => {
        for (const [localName, entry] of importedByLocalName.entries()) {
          const binding = programPath.scope.getBinding(localName);
          const key = this.getOrCreateBindingKey(binding, localName);
          if (entry.taint && entry.taint.tainted) {
            this.taintedBindings.set(key, {
              ...entry.taint,
              propagationPath: [...entry.taint.propagationPath, `import:${localName}`],
            });
          }
          if (entry.fnSummary) {
            this.functionSummaries.set(key, entry.fnSummary);
            this.importedFunctionSummaries.set(localName, entry.fnSummary);
          }
        }
        programPath.stop();
      },
    });
  }

  private buildFunctionSummaries(): void {
    const fnNodes = new Map<string, FnNodeEntry>();

    traverse(this.ast, {
      FunctionDeclaration: (nodePath) => {
        if (nodePath.node.id && t.isBlockStatement(nodePath.node.body)) {
          const key = this.resolveIdKey(nodePath.node.id, nodePath.scope);
          const params = nodePath.node.params.map(extractParamName);
          const paramKeys = nodePath.node.params.map((p) => {
            if (t.isIdentifier(p)) {
              return this.resolveIdKey(p, nodePath.scope);
            }
            return '';
          });
          fnNodes.set(key, {
            key,
            name: nodePath.node.id.name,
            params,
            paramKeys,
            body: nodePath.node.body,
          });
        }
      },
      VariableDeclarator: (nodePath) => {
        if (!t.isIdentifier(nodePath.node.id)) return;
        const init = nodePath.node.init;
        if (init && (t.isArrowFunctionExpression(init) || t.isFunctionExpression(init))) {
          const key = this.resolveIdKey(nodePath.node.id, nodePath.scope);
          const params = init.params.map(extractParamName);
          const paramKeys = init.params.map((p) => {
            if (t.isIdentifier(p)) {
              const fnScope = nodePath.get('init').scope;
              return this.resolveIdKey(p, fnScope);
            }
            return '';
          });
          fnNodes.set(key, {
            key,
            name: nodePath.node.id.name,
            params,
            paramKeys,
            body: init.body,
          });
        }
      },
    });

    const sortedKeys = [...fnNodes.keys()].sort();
    for (const key of sortedKeys) {
      this.summarizeFunction(key, fnNodes, new Set<string>(), 0);
    }
  }

  private summarizeFunction(
    fnKey: string,
    fnNodes: Map<string, FnNodeEntry>,
    visiting: Set<string>,
    depth: number
  ): FunctionSummary {
    const existing = this.functionSummaries.get(fnKey);
    if (existing) return existing;

    const entry = fnNodes.get(fnKey);
    if (!entry) {
      return {
        name: fnKey,
        paramCount: 0,
        taintedParamToReturn: [],
        returnsSource: null,
      };
    }

    if (depth > this.maxCallDepth) {
      this.callDepthTruncated = true;
      return {
        name: entry.name,
        paramCount: entry.params.length,
        taintedParamToReturn: [],
        returnsSource: null,
      };
    }

    if (visiting.has(fnKey)) {
      return {
        name: entry.name,
        paramCount: entry.params.length,
        taintedParamToReturn: [],
        returnsSource: null,
      };
    }

    visiting.add(fnKey);
    const taintedParams = new Set<number>();
    const sanitizedCats = new Set<SastCategory>();
    let returnsSource: TaintInfo | null = null;

    // Intra-function local binding map: bindingKey -> { paramIndices, source, sanitized }
    interface LocalVal {
      params: Set<number>;
      source: TaintInfo | null;
      sanitized: Set<SastCategory>;
    }
    const locals = new Map<string, LocalVal>();
    for (let i = 0; i < entry.params.length; i++) {
      if (entry.paramKeys[i]) {
        locals.set(entry.paramKeys[i], {
          params: new Set([i]),
          source: null,
          sanitized: new Set(),
        });
      }
    }

    const inspectExpr = (expr: t.Node | null | undefined): LocalVal => {
      const empty: LocalVal = { params: new Set(), source: null, sanitized: new Set() };
      if (!expr) return empty;
      const unwrapped = unwrapExpression(expr as t.Expression);

      const directSource = identifyTaintSource(unwrapped);
      if (directSource) {
        return { params: new Set(), source: directSource, sanitized: new Set() };
      }

      if (t.isIdentifier(unwrapped)) {
        const key = this.resolveIdKey(unwrapped);
        const local = locals.get(key);
        if (local) {
          return {
            params: new Set(local.params),
            source: local.source,
            sanitized: new Set(local.sanitized),
          };
        }
        const pIdx = entry.params.indexOf(unwrapped.name);
        if (pIdx >= 0) {
          return { params: new Set([pIdx]), source: null, sanitized: new Set() };
        }
        // Check module-level / already known tainted binding
        const outer = this.taintedBindings.get(key);
        if (outer) {
          return {
            params: new Set(),
            source: outer,
            sanitized: new Set(outer.sanitizedCategories ?? []),
          };
        }
        return empty;
      }

      if (t.isMemberExpression(unwrapped) || t.isOptionalMemberExpression(unwrapped)) {
        return inspectExpr(unwrapped.object);
      }

      if (t.isAwaitExpression(unwrapped)) {
        return inspectExpr(unwrapped.argument);
      }

      if (t.isBinaryExpression(unwrapped) && unwrapped.operator === '+') {
        const l = inspectExpr(unwrapped.left);
        const r = inspectExpr(unwrapped.right);
        return {
          params: new Set([...l.params, ...r.params]),
          source: l.source ?? r.source,
          sanitized: new Set(),
        };
      }

      if (t.isTemplateLiteral(unwrapped)) {
        const params = new Set<number>();
        let source: TaintInfo | null = null;
        for (const sub of unwrapped.expressions) {
          const res = inspectExpr(sub);
          for (const p of res.params) params.add(p);
          if (!source && res.source) source = res.source;
        }
        return { params, source, sanitized: new Set() };
      }

      if (t.isConditionalExpression(unwrapped)) {
        const c = inspectExpr(unwrapped.consequent);
        const a = inspectExpr(unwrapped.alternate);
        return {
          params: new Set([...c.params, ...a.params]),
          source: c.source ?? a.source,
          sanitized: new Set(),
        };
      }

      if (t.isLogicalExpression(unwrapped)) {
        const l = inspectExpr(unwrapped.left);
        const r = inspectExpr(unwrapped.right);
        return {
          params: new Set([...l.params, ...r.params]),
          source: l.source ?? r.source,
          sanitized: new Set(),
        };
      }

      if (t.isCallExpression(unwrapped)) {
        const sanitizedHere = new Set<SastCategory>();
        for (const cat of SINK_CATEGORIES) {
          const san = evaluateCallSanitizer(unwrapped, cat);
          if (san?.sufficient) sanitizedHere.add(cat);
        }

        if (t.isIdentifier(unwrapped.callee)) {
          const calleeKey = this.resolveIdKey(unwrapped.callee);
          const calleeEntry = fnNodes.get(calleeKey);
          const calleeSummary = calleeEntry
            ? this.summarizeFunction(calleeKey, fnNodes, visiting, depth + 1)
            : this.getFunctionSummaryByName(unwrapped.callee.name);

          if (calleeSummary) {
            const params = new Set<number>();
            let source = calleeSummary.returnsSource;
            for (const pIdx of calleeSummary.taintedParamToReturn) {
              const arg = unwrapped.arguments[pIdx];
              if (arg) {
                const res = inspectExpr(arg);
                for (const p of res.params) params.add(p);
                if (!source && res.source) source = res.source;
              }
            }
            const mergedSan = new Set([...sanitizedHere, ...(calleeSummary.sanitizedCategories ?? [])]);
            return { params, source, sanitized: mergedSan };
          }
        }

        // Unknown/external call: propagate argument taint conservatively unless sanitized
        const params = new Set<number>();
        let source: TaintInfo | null = null;
        for (const arg of unwrapped.arguments) {
          const res = inspectExpr(arg);
          for (const p of res.params) params.add(p);
          if (!source && res.source) source = res.source;
        }
        return { params, source, sanitized: sanitizedHere };
      }

      return empty;
    };

    if (t.isExpression(entry.body)) {
      const res = inspectExpr(entry.body);
      for (const p of res.params) taintedParams.add(p);
      returnsSource = res.source;
      for (const c of res.sanitized) sanitizedCats.add(c);
    } else if (t.isBlockStatement(entry.body)) {
      // Collect statements recursively within this function (excluding nested functions)
      const stmts: t.Statement[] = [];
      const collectStmts = (block: t.Statement | t.Statement[]) => {
        const arr = Array.isArray(block) ? block : [block];
        for (const s of arr) {
          stmts.push(s);
          if (t.isBlockStatement(s)) collectStmts(s.body);
          else if (t.isIfStatement(s)) {
            collectStmts(s.consequent);
            if (s.alternate) collectStmts(s.alternate);
          } else if (t.isTryStatement(s)) {
            collectStmts(s.block);
            if (s.handler) collectStmts(s.handler.body);
            if (s.finalizer) collectStmts(s.finalizer);
          } else if (t.isForStatement(s) || t.isWhileStatement(s) || t.isDoWhileStatement(s) || t.isForOfStatement(s) || t.isForInStatement(s)) {
            collectStmts(s.body);
          } else if (t.isSwitchStatement(s)) {
            for (const c of s.cases) collectStmts(c.consequent);
          }
        }
      };
      collectStmts(entry.body.body);

      // Bounded intra-function fixpoint over local assignments & returns
      for (let iter = 0; iter < 8; iter++) {
        let localChanged = false;
        for (const stmt of stmts) {
          if (t.isVariableDeclaration(stmt)) {
            for (const decl of stmt.declarations) {
              if (t.isIdentifier(decl.id) && decl.init) {
                const key = this.resolveIdKey(decl.id);
                const val = inspectExpr(decl.init);
                const prev = locals.get(key);
                const sigNew = `${[...val.params].sort().join(',')}|${taintSignature(val.source)}|${[...val.sanitized].sort().join(',')}`;
                const sigOld = prev
                  ? `${[...prev.params].sort().join(',')}|${taintSignature(prev.source)}|${[...prev.sanitized].sort().join(',')}`
                  : '';
                if (sigNew !== sigOld) {
                  locals.set(key, val);
                  localChanged = true;
                }
              }
            }
          } else if (
            t.isExpressionStatement(stmt) &&
            t.isAssignmentExpression(stmt.expression) &&
            t.isIdentifier(stmt.expression.left)
          ) {
            const key = this.resolveIdKey(stmt.expression.left);
            const val = inspectExpr(stmt.expression.right);
            const prev = locals.get(key);
            const sigNew = `${[...val.params].sort().join(',')}|${taintSignature(val.source)}|${[...val.sanitized].sort().join(',')}`;
            const sigOld = prev
              ? `${[...prev.params].sort().join(',')}|${taintSignature(prev.source)}|${[...prev.sanitized].sort().join(',')}`
              : '';
            if (sigNew !== sigOld) {
              locals.set(key, val);
              localChanged = true;
            }
          }
        }
        if (!localChanged) break;
      }

      for (const stmt of stmts) {
        if (t.isReturnStatement(stmt) && stmt.argument) {
          const res = inspectExpr(stmt.argument);
          for (const p of res.params) taintedParams.add(p);
          if (!returnsSource && res.source) returnsSource = res.source;
          for (const c of res.sanitized) sanitizedCats.add(c);
        }
      }
    }

    visiting.delete(fnKey);

    const summary: FunctionSummary = {
      name: entry.name,
      paramCount: entry.params.length,
      taintedParamToReturn: [...taintedParams].sort((a, b) => a - b),
      returnsSource,
      ...(sanitizedCats.size > 0 ? { sanitizedCategories: [...sanitizedCats] } : {}),
    };
    this.functionSummaries.set(fnKey, summary);
    return summary;
  }

  private bindPatternTaint(
    pattern: t.Node,
    rhsTaint: TaintInfo | null,
    scope: NodePath['scope'],
    stepPrefix: string
  ): boolean {
    let changed = false;

    if (t.isIdentifier(pattern)) {
      const key = this.resolveIdKey(pattern, scope);
      const prev = this.taintedBindings.get(key);
      if (rhsTaint && rhsTaint.tainted) {
        const next: TaintInfo = {
          ...rhsTaint,
          propagationPath: [...rhsTaint.propagationPath, `${stepPrefix}:${pattern.name}`],
        };
        if (taintSignature(prev) !== taintSignature(next)) {
          this.taintedBindings.set(key, next);
          changed = true;
        }
      }
      return changed;
    }

    if (t.isAssignmentPattern(pattern)) {
      return this.bindPatternTaint(pattern.left, rhsTaint, scope, stepPrefix);
    }

    if (t.isRestElement(pattern)) {
      return this.bindPatternTaint(pattern.argument, rhsTaint, scope, stepPrefix);
    }

    if (t.isObjectPattern(pattern)) {
      for (const prop of pattern.properties) {
        if (t.isObjectProperty(prop)) {
          const propName = t.isIdentifier(prop.key)
            ? prop.key.name
            : t.isStringLiteral(prop.key)
              ? prop.key.value
              : 'prop';
          if (this.bindPatternTaint(prop.value, rhsTaint, scope, `${stepPrefix}:${propName}`)) {
            changed = true;
          }
        } else if (t.isRestElement(prop)) {
          if (this.bindPatternTaint(prop.argument, rhsTaint, scope, stepPrefix)) {
            changed = true;
          }
        }
      }
      return changed;
    }

    if (t.isArrayPattern(pattern)) {
      for (const elem of pattern.elements) {
        if (elem && this.bindPatternTaint(elem, rhsTaint, scope, stepPrefix)) {
          changed = true;
        }
      }
      return changed;
    }

    return changed;
  }

  private collectVariableTaintFixpoint(): void {
    let changed = true;
    let iterations = 0;

    while (changed && iterations < this.maxFixpointIterations) {
      changed = false;
      iterations++;

      traverse(this.ast, {
        VariableDeclarator: (nodePath) => {
          const { id, init } = nodePath.node;
          if (!init) return;

          if (t.isObjectPattern(id) && t.isObjectExpression(init)) {
            // Match specific property initializers when RHS is an object literal
            const propMap = new Map<string, t.Expression>();
            for (const p of init.properties) {
              if (t.isObjectProperty(p) && t.isExpression(p.value)) {
                const k = t.isIdentifier(p.key) ? p.key.name : t.isStringLiteral(p.key) ? p.key.value : '';
                if (k) propMap.set(k, p.value);
              }
            }
            for (const prop of id.properties) {
              if (t.isObjectProperty(prop)) {
                const k = t.isIdentifier(prop.key) ? prop.key.name : t.isStringLiteral(prop.key) ? prop.key.value : '';
                const rhsExpr = k ? propMap.get(k) : undefined;
                const taint = rhsExpr
                  ? this.evaluateNodeTaint(rhsExpr, 'general')
                  : this.evaluateNodeTaint(init, 'general');
                if (this.bindPatternTaint(prop.value, taint, nodePath.scope, 'destruct')) {
                  changed = true;
                }
              }
            }
            return;
          }

          const taint = this.evaluateNodeTaint(init, 'general');
          if (taint && taint.tainted) {
            const prefix = t.isObjectPattern(id) || t.isArrayPattern(id) ? 'destruct' : 'var';
            if (this.bindPatternTaint(id, taint, nodePath.scope, prefix)) {
              changed = true;
            }
          }
        },
        AssignmentExpression: (nodePath) => {
          const { left, right, operator } = nodePath.node;
          const rhsTaint = this.evaluateNodeTaint(right, 'general');

          if (t.isIdentifier(left)) {
            const key = this.resolveIdKey(left, nodePath.scope);
            const prev = this.taintedBindings.get(key);

            if (operator === '=' && (!rhsTaint || !rhsTaint.tainted)) {
              // Taint kill on clean direct reassignment (only if previously tainted)
              if (prev && prev.tainted) {
                this.taintedBindings.delete(key);
                changed = true;
              }
              return;
            }

            if (rhsTaint && rhsTaint.tainted) {
              const next: TaintInfo = {
                ...rhsTaint,
                propagationPath: [...rhsTaint.propagationPath, `assign:${left.name}`],
              };
              if (taintSignature(prev) !== taintSignature(next)) {
                this.taintedBindings.set(key, next);
                changed = true;
              }
            }
          } else if (t.isMemberExpression(left)) {
            // Propagate taint to base object identifier when writing `obj.prop = tainted`
            let base: t.Node = left.object;
            while (t.isMemberExpression(base)) base = base.object;
            if (t.isIdentifier(base) && rhsTaint && rhsTaint.tainted) {
              const key = this.resolveIdKey(base, nodePath.scope);
              const prev = this.taintedBindings.get(key);
              const next: TaintInfo = {
                ...rhsTaint,
                propagationPath: [...rhsTaint.propagationPath, `prop-assign:${base.name}`],
              };
              if (taintSignature(prev) !== taintSignature(next)) {
                this.taintedBindings.set(key, next);
                changed = true;
              }
            }
          }
        },
      });
    }

    this.fixpointIterations = iterations;
    if (changed && iterations >= this.maxFixpointIterations) {
      this.budgetExhausted = true;
    }
  }

  public evaluateNodeTaint(
    node: t.Node | null | undefined,
    targetCategory: SastCategory | 'general' = 'general',
    visitedKeys = new Set<string>()
  ): TaintInfo | null {
    if (!node) return null;
    const unwrapped = unwrapExpression(node as t.Expression);

    // 1. Direct taint source
    const directSource = identifyTaintSource(unwrapped);
    if (directSource) return directSource;

    // 2. Identifier lookup (scope-safe via idToBindingKey)
    if (t.isIdentifier(unwrapped)) {
      const key = this.idToBindingKey.get(unwrapped) ?? `g:${unwrapped.name}`;
      if (visitedKeys.has(key)) return null;
      const info = this.taintedBindings.get(key);
      if (!info) return null;
      if (
        targetCategory !== 'general' &&
        info.sanitizedCategories?.includes(targetCategory)
      ) {
        return null;
      }
      return info;
    }

    // 3. MemberExpression / OptionalMemberExpression
    if (t.isMemberExpression(unwrapped) || t.isOptionalMemberExpression(unwrapped)) {
      return this.evaluateNodeTaint(unwrapped.object, targetCategory, visitedKeys);
    }

    // 4. Await / Sequence / TaggedTemplate
    if (t.isAwaitExpression(unwrapped)) {
      return this.evaluateNodeTaint(unwrapped.argument, targetCategory, visitedKeys);
    }
    if (t.isSequenceExpression(unwrapped) && unwrapped.expressions.length > 0) {
      return this.evaluateNodeTaint(
        unwrapped.expressions[unwrapped.expressions.length - 1],
        targetCategory,
        visitedKeys
      );
    }
    if (t.isTaggedTemplateExpression(unwrapped)) {
      return this.evaluateNodeTaint(unwrapped.quasi, targetCategory, visitedKeys);
    }

    // 5. Binary concatenation (+)
    if (t.isBinaryExpression(unwrapped) && unwrapped.operator === '+') {
      const leftTaint = this.evaluateNodeTaint(unwrapped.left, targetCategory, visitedKeys);
      const rightTaint = this.evaluateNodeTaint(unwrapped.right, targetCategory, visitedKeys);
      return this.mergeTaint(leftTaint, rightTaint);
    }

    // 6. TemplateLiteral
    if (t.isTemplateLiteral(unwrapped)) {
      let combined: TaintInfo | null = null;
      for (const expr of unwrapped.expressions) {
        const tInfo = this.evaluateNodeTaint(expr, targetCategory, visitedKeys);
        combined = this.mergeTaint(combined, tInfo);
      }
      return combined;
    }

    // 7. ObjectExpression / ArrayExpression
    if (t.isObjectExpression(unwrapped)) {
      let combined: TaintInfo | null = null;
      for (const prop of unwrapped.properties) {
        if (t.isObjectProperty(prop)) {
          const valTaint = this.evaluateNodeTaint(prop.value, targetCategory, visitedKeys);
          combined = this.mergeTaint(combined, valTaint);
        } else if (t.isSpreadElement(prop)) {
          const spreadTaint = this.evaluateNodeTaint(prop.argument, targetCategory, visitedKeys);
          combined = this.mergeTaint(combined, spreadTaint);
        }
      }
      return combined;
    }
    if (t.isArrayExpression(unwrapped)) {
      let combined: TaintInfo | null = null;
      for (const elem of unwrapped.elements) {
        if (!elem) continue;
        const elemTaint = t.isSpreadElement(elem)
          ? this.evaluateNodeTaint(elem.argument, targetCategory, visitedKeys)
          : this.evaluateNodeTaint(elem, targetCategory, visitedKeys);
        combined = this.mergeTaint(combined, elemTaint);
      }
      return combined;
    }

    // 8. ConditionalExpression / LogicalExpression
    if (t.isConditionalExpression(unwrapped)) {
      const cTaint = this.evaluateNodeTaint(unwrapped.consequent, targetCategory, visitedKeys);
      const aTaint = this.evaluateNodeTaint(unwrapped.alternate, targetCategory, visitedKeys);
      return this.mergeTaint(cTaint, aTaint);
    }
    if (t.isLogicalExpression(unwrapped)) {
      const lTaint = this.evaluateNodeTaint(unwrapped.left, targetCategory, visitedKeys);
      const rTaint = this.evaluateNodeTaint(unwrapped.right, targetCategory, visitedKeys);
      return this.mergeTaint(lTaint, rTaint);
    }

    // 9. CallExpression / OptionalCallExpression
    if (t.isCallExpression(unwrapped) || t.isOptionalCallExpression(unwrapped)) {
      const asCall = unwrapped as t.CallExpression;

      // 9a. Direct sink-category sanitizer check
      if (targetCategory !== 'general') {
        const sanitizer = evaluateCallSanitizer(asCall, targetCategory);
        if (sanitizer?.sufficient) {
          return null;
        }
      }

      // Track categories sufficiently sanitized by this call when evaluating for 'general'
      const sanitizedHere: SastCategory[] = [];
      if (targetCategory === 'general') {
        for (const cat of SINK_CATEGORIES) {
          const san = evaluateCallSanitizer(asCall, cat);
          if (san?.sufficient) sanitizedHere.push(cat);
        }
      }

      // 9b. Interprocedural / cross-module summary resolution
      if (t.isIdentifier(asCall.callee)) {
        const calleeKey = this.idToBindingKey.get(asCall.callee);
        const summary =
          (calleeKey ? this.functionSummaries.get(calleeKey) : undefined) ??
          this.getFunctionSummaryByName(asCall.callee.name);

        if (summary) {
          if (summary.returnsSource) {
            return {
              ...summary.returnsSource,
              propagationPath: [...summary.returnsSource.propagationPath, `call:${summary.name}`],
              ...(sanitizedHere.length > 0 || summary.sanitizedCategories
                ? {
                    sanitizedCategories: [
                      ...new Set([...sanitizedHere, ...(summary.sanitizedCategories ?? [])]),
                    ],
                  }
                : {}),
            };
          }
          for (const pIdx of summary.taintedParamToReturn) {
            const arg = asCall.arguments[pIdx];
            const argTaint = this.evaluateNodeTaint(arg, targetCategory, visitedKeys);
            if (argTaint) {
              const mergedSan = [
                ...new Set([
                  ...(argTaint.sanitizedCategories ?? []),
                  ...sanitizedHere,
                  ...(summary.sanitizedCategories ?? []),
                ]),
              ];
              if (targetCategory !== 'general' && mergedSan.includes(targetCategory)) {
                return null;
              }
              return {
                ...argTaint,
                propagationPath: [...argTaint.propagationPath, `call:${summary.name}`],
                ...(mergedSan.length > 0 ? { sanitizedCategories: mergedSan } : {}),
              };
            }
          }
          // Known summary returned clean for these args — do not fall through!
          return null;
        }
      }

      // 9c. Fallback for unresolved external/method calls: propagate any tainted argument
      for (const arg of asCall.arguments) {
        const argTaint = this.evaluateNodeTaint(arg, targetCategory, visitedKeys);
        if (argTaint) {
          const sanitizer =
            targetCategory !== 'general' ? evaluateCallSanitizer(asCall, targetCategory) : null;
          const mergedSan = [...new Set([...(argTaint.sanitizedCategories ?? []), ...sanitizedHere])];
          if (targetCategory !== 'general' && mergedSan.includes(targetCategory)) {
            return null;
          }
          return {
            ...argTaint,
            propagationPath: [...argTaint.propagationPath, 'call'],
            ...(sanitizer && !sanitizer.sufficient ? { sanitizer } : {}),
            ...(mergedSan.length > 0 ? { sanitizedCategories: mergedSan } : {}),
          };
        }
      }
    }

    return null;
  }

  private mergeTaint(a: TaintInfo | null, b: TaintInfo | null): TaintInfo | null {
    if (!a) return b;
    if (!b) return a;
    const labels: TaintLabel[] = [...new Set([...a.labels, ...b.labels])];
    const commonSanitized =
      a.sanitizedCategories && b.sanitizedCategories
        ? a.sanitizedCategories.filter((c) => b.sanitizedCategories!.includes(c))
        : undefined;
    return {
      tainted: true,
      labels,
      sourceName: a.sourceName,
      sourceLine: a.sourceLine,
      propagationPath: [...new Set([...a.propagationPath, ...b.propagationPath])],
      sanitizer: a.sanitizer ?? b.sanitizer,
      ...(commonSanitized && commonSanitized.length > 0
        ? { sanitizedCategories: commonSanitized }
        : {}),
    };
  }
}
