// src/scanners/sast/analysis/taintTracker.ts
// Deterministic intra-file taint tracker with bounded interprocedural function summaries,
// cycle detection, and sanitizer-aware propagation.

import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { FunctionSummary, SastCategory, TaintInfo } from '../types';
import { evaluateCallSanitizer } from './sanitizers';
import { identifyTaintSource } from './sources';

const DEFAULT_MAX_CALL_DEPTH = 3;

export class TaintTracker {
  private readonly taintedVars = new Map<string, TaintInfo>();
  private readonly functionSummaries = new Map<string, FunctionSummary>();
  private readonly maxCallDepth: number;

  constructor(
    ast: t.File,
    options: { interprocedural?: boolean; maxCallDepth?: number } = {}
  ) {
    this.maxCallDepth = Math.max(0, options.maxCallDepth ?? DEFAULT_MAX_CALL_DEPTH);
    if (options.interprocedural !== false && this.maxCallDepth > 0) {
      this.buildFunctionSummaries(ast);
    }
    this.collectVariableTaint(ast);
  }

  private buildFunctionSummaries(ast: t.File): void {
    const fnNodes = new Map<string, { params: string[]; body: t.BlockStatement | t.Expression }>();

    traverse(ast, {
      FunctionDeclaration(path) {
        if (!path.node.id) return;
        const params = path.node.params.map((p) => (t.isIdentifier(p) ? p.name : ''));
        fnNodes.set(path.node.id.name, { params, body: path.node.body });
      },
      VariableDeclarator(path) {
        const { id, init } = path.node;
        if (
          t.isIdentifier(id) &&
          (t.isArrowFunctionExpression(init) || t.isFunctionExpression(init))
        ) {
          const params = init.params.map((p) => (t.isIdentifier(p) ? p.name : ''));
          fnNodes.set(id.name, { params, body: init.body });
        }
      },
    });

    // Deterministic order
    const fnNames = Array.from(fnNodes.keys()).sort();
    for (const fnName of fnNames) {
      const summary = this.summarizeFunction(fnName, fnNodes, new Set(), 0);
      this.functionSummaries.set(fnName, summary);
    }
  }

  private summarizeFunction(
    fnName: string,
    fnNodes: Map<string, { params: string[]; body: t.BlockStatement | t.Expression }>,
    visiting: Set<string>,
    depth: number
  ): FunctionSummary {
    const entry = fnNodes.get(fnName);
    if (!entry || visiting.has(fnName) || depth > this.maxCallDepth) {
      return { name: fnName, paramCount: entry?.params.length ?? 0, taintedParamToReturn: [], returnsSource: null };
    }

    visiting.add(fnName);
    const paramIndices = new Set<number>();
    let returnsSource: TaintInfo | null = null;

    const inspectReturnExpr = (expr: t.Node) => {
      const directSource = identifyTaintSource(expr);
      if (directSource) {
        returnsSource = directSource;
        return;
      }
      if (t.isIdentifier(expr)) {
        const idx = entry.params.indexOf(expr.name);
        if (idx !== -1) paramIndices.add(idx);
        return;
      }
      if (t.isBinaryExpression(expr) && expr.operator === '+') {
        inspectReturnExpr(expr.left);
        inspectReturnExpr(expr.right);
        return;
      }
      if (t.isTemplateLiteral(expr)) {
        for (const sub of expr.expressions) inspectReturnExpr(sub);
        return;
      }
      if (t.isCallExpression(expr) && t.isIdentifier(expr.callee)) {
        const calleeSummary = this.summarizeFunction(expr.callee.name, fnNodes, visiting, depth + 1);
        if (calleeSummary.returnsSource) returnsSource = calleeSummary.returnsSource;
        for (const pIdx of calleeSummary.taintedParamToReturn) {
          const arg = expr.arguments[pIdx];
          if (arg) inspectReturnExpr(arg);
        }
      }
    };

    if (!t.isBlockStatement(entry.body)) {
      inspectReturnExpr(entry.body);
    } else {
      for (const stmt of entry.body.body) {
        if (t.isReturnStatement(stmt) && stmt.argument) {
          inspectReturnExpr(stmt.argument);
        }
      }
    }

    visiting.delete(fnName);
    return {
      name: fnName,
      paramCount: entry.params.length,
      taintedParamToReturn: Array.from(paramIndices).sort((a, b) => a - b),
      returnsSource,
    };
  }

  private collectVariableTaint(ast: t.File): void {
    // Two passes handle simple forward/local assignments deterministically
    for (let pass = 0; pass < 2; pass++) {
      traverse(ast, {
        VariableDeclarator: (nodePath) => {
          const { id, init } = nodePath.node;
          if (!init) return;

          if (t.isIdentifier(id)) {
            const taint = this.evaluateNodeTaint(init, 'general');
            if (taint?.tainted) {
              this.taintedVars.set(id.name, {
                ...taint,
                propagationPath: [...taint.propagationPath, `assign:${id.name}`],
              });
            }
          } else if (t.isObjectPattern(id)) {
            const baseTaint = this.evaluateNodeTaint(init, 'general');
            if (baseTaint?.tainted) {
              for (const prop of id.properties) {
                if (t.isObjectProperty(prop) && t.isIdentifier(prop.value)) {
                  this.taintedVars.set(prop.value.name, {
                    ...baseTaint,
                    propagationPath: [...baseTaint.propagationPath, `destructure:${prop.value.name}`],
                  });
                }
              }
            }
          }
        },
        AssignmentExpression: (nodePath) => {
          const { left, right } = nodePath.node;
          if (t.isIdentifier(left)) {
            const taint = this.evaluateNodeTaint(right, 'general');
            if (taint?.tainted) {
              this.taintedVars.set(left.name, {
                ...taint,
                propagationPath: [...taint.propagationPath, `reassign:${left.name}`],
              });
            }
          }
        },
      });
    }
  }

  public evaluateNodeTaint(
    node: t.Node | null | undefined,
    targetCategory: SastCategory | 'general',
    visitedVars = new Set<string>()
  ): TaintInfo | null {
    if (!node) return null;

    // Direct taint source
    const directSource = identifyTaintSource(node);
    if (directSource) return directSource;

    // Identifier lookup
    if (t.isIdentifier(node)) {
      if (visitedVars.has(node.name)) return null;
      const existing = this.taintedVars.get(node.name);
      return existing ?? null;
    }

    // MemberExpression on a tainted base object (e.g. body.email where body = req.body)
    if (t.isMemberExpression(node)) {
      const baseTaint = this.evaluateNodeTaint(node.object, targetCategory, visitedVars);
      if (baseTaint?.tainted) return baseTaint;
    }

    // String concatenation: a + b
    if (t.isBinaryExpression(node) && node.operator === '+') {
      const leftTaint = this.evaluateNodeTaint(node.left, targetCategory, visitedVars);
      if (leftTaint?.tainted) return leftTaint;
      return this.evaluateNodeTaint(node.right, targetCategory, visitedVars);
    }

    // Template literal: `... ${expr} ...`
    if (t.isTemplateLiteral(node)) {
      for (const expr of node.expressions) {
        const subTaint = this.evaluateNodeTaint(expr, targetCategory, visitedVars);
        if (subTaint?.tainted) return subTaint;
      }
      return null;
    }

    // Object literal: { key: taintedVal }
    if (t.isObjectExpression(node)) {
      for (const prop of node.properties) {
        if (t.isObjectProperty(prop)) {
          const valTaint = this.evaluateNodeTaint(prop.value, targetCategory, visitedVars);
          if (valTaint?.tainted) return valTaint;
        } else if (t.isSpreadElement(prop)) {
          const spreadTaint = this.evaluateNodeTaint(prop.argument, targetCategory, visitedVars);
          if (spreadTaint?.tainted) return spreadTaint;
        }
      }
      return null;
    }

    // Conditional / Logical expression: cond ? a : b | a || b | a ?? b
    if (t.isConditionalExpression(node)) {
      return (
        this.evaluateNodeTaint(node.consequent, targetCategory, visitedVars) ??
        this.evaluateNodeTaint(node.alternate, targetCategory, visitedVars)
      );
    }
    if (t.isLogicalExpression(node)) {
      return (
        this.evaluateNodeTaint(node.left, targetCategory, visitedVars) ??
        this.evaluateNodeTaint(node.right, targetCategory, visitedVars)
      );
    }

    // CallExpression: check sanitizers first, then function summaries
    if (t.isCallExpression(node)) {
      if (targetCategory !== 'general') {
        const sanitizer = evaluateCallSanitizer(node, targetCategory);
        if (sanitizer?.sufficient) {
          return null; // Sanitized for this specific context
        }
      }

      if (t.isIdentifier(node.callee)) {
        const summary = this.functionSummaries.get(node.callee.name);
        if (summary) {
          if (summary.returnsSource) return summary.returnsSource;
          for (const idx of summary.taintedParamToReturn) {
            const argTaint = this.evaluateNodeTaint(node.arguments[idx], targetCategory, visitedVars);
            if (argTaint?.tainted) {
              return {
                ...argTaint,
                propagationPath: [...argTaint.propagationPath, `call:${node.callee.name}()`],
              };
            }
          }
        }
      }

      // Check method calls like path.join(dir, taintedInput) or String(taintedInput)
      for (const arg of node.arguments) {
        const argTaint = this.evaluateNodeTaint(arg, targetCategory, visitedVars);
        if (argTaint?.tainted) {
          if (targetCategory !== 'general') {
            const sanitizer = evaluateCallSanitizer(node, targetCategory);
            if (sanitizer && !sanitizer.sufficient) {
              return { ...argTaint, sanitizer };
            }
          }
          return argTaint;
        }
      }
    }

    return null;
  }

  public getFunctionSummaryCount(): number {
    return this.functionSummaries.size;
  }
}
