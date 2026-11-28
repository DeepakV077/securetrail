// src/scanners/sast/analyzers/injectionAnalyzer.ts
// Implements SAST-001 (SQLi), SAST-002 (NoSQLi), SAST-003 (Command Injection),
// SAST-004 (Tainted Code Injection), and SAST-005 (Non-tainted Unsafe Dynamic Eval).

import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { RawFinding } from '../../../core/findings/finding';
import { redactEvidence } from '../../../utils/redaction/redactor';
import { scoreFindingConfidence } from '../analysis/confidence';
import { TaintTracker } from '../analysis/taintTracker';
import { SAST_RULE_MAP } from '../rules/sastRules';
import { ParsedSastFile } from '../types';

const SQL_METHODS = new Set(['query', 'execute', 'raw', '$queryRawUnsafe', '$executeRawUnsafe']);
const NOSQL_METHODS = new Set(['find', 'findOne', 'findOneAndUpdate', 'updateOne', 'deleteOne', 'aggregate']);

function getCalleeParts(callee: t.Node): { obj?: string; prop?: string; full: string } {
  if (t.isIdentifier(callee)) return { prop: callee.name, full: callee.name };
  if (t.isMemberExpression(callee) && !callee.computed && t.isIdentifier(callee.property)) {
    const obj = t.isIdentifier(callee.object) ? callee.object.name : undefined;
    return { obj, prop: callee.property.name, full: obj ? `${obj}.${callee.property.name}` : callee.property.name };
  }
  return { full: '' };
}

function hasShellTrueOption(args: readonly t.Node[]): boolean {
  const opts = args.find((a) => t.isObjectExpression(a)) as t.ObjectExpression | undefined;
  if (!opts) return false;
  return opts.properties.some(
    (p) =>
      t.isObjectProperty(p) &&
      t.isIdentifier(p.key, { name: 'shell' }) &&
      t.isBooleanLiteral(p.value, { value: true })
  );
}

export function analyzeInjections(file: ParsedSastFile, tracker: TaintTracker): RawFinding[] {
  if (!file.ast) return [];
  const findings: RawFinding[] = [];

  traverse(file.ast, {
    CallExpression(nodePath) {
      const node = nodePath.node;
      const line = node.loc?.start.line ?? 1;
      const col = node.loc?.start.column ?? 0;
      const { obj, prop, full } = getCalleeParts(node.callee);

      // SAST-001: SQL Injection
      if (prop && SQL_METHODS.has(prop) && node.arguments.length >= 1) {
        const sqlArg = node.arguments[0];
        // Safe parameterized query: static string literal as arg[0] even if arg[1] is tainted
        if (!t.isStringLiteral(sqlArg)) {
          const taint = tracker.evaluateNodeTaint(sqlArg, 'injection');
          if (taint?.tainted) {
            const rule = SAST_RULE_MAP.get('SAST-001')!;
            findings.push({
              ruleId: rule.id,
              scanner: 'sast',
              title: `SQL Injection via ${full || prop}()`,
              description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${prop}().`,
              severity: rule.defaultSeverity,
              confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
              location: { file: file.filePath, startLine: line, startColumn: col },
              evidence: redactEvidence(file.lines[line - 1] ?? `${prop}(...)`),
              remediation: rule.remediation,
              fingerprintDiscriminator: `${rule.id}:${prop}:${line}`,
              metadata: { sink: full || prop, source: taint.sourceName, path: taint.propagationPath },
            });
          }
        }
      }

      // SAST-002: NoSQL Injection (String() does NOT clear taint)
      if (prop && NOSQL_METHODS.has(prop) && node.arguments.length >= 1) {
        const queryArg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(queryArg, 'injection');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-002')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Potential NoSQL Injection in ${full || prop}()`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${prop}().${taint.sanitizer ? ` Note: ${taint.sanitizer.reason}` : ''}`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${prop}(...)`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${prop}:${line}`,
            metadata: { sink: full || prop, source: taint.sourceName, path: taint.propagationPath },
          });
        }
      }

      // SAST-003: Command Injection
      const isShellExec =
        prop === 'exec' ||
        prop === 'execSync' ||
        ((prop === 'spawn' || prop === 'spawnSync') && hasShellTrueOption(node.arguments));
      if (isShellExec && node.arguments.length >= 1) {
        const cmdArg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(cmdArg, 'injection');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-003')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Command Injection via ${full || prop}()`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${prop}().`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${prop}(...)`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${prop}:${line}`,
            metadata: { sink: full || prop, source: taint.sourceName, path: taint.propagationPath },
          });
        }
      }

      // SAST-004 (tainted) vs SAST-005 (non-tainted dynamic eval) — mutually exclusive
      const isEvalSink =
        full === 'eval' ||
        (obj === 'vm' && (prop === 'runInNewContext' || prop === 'runInThisContext')) ||
        ((full === 'setTimeout' || full === 'setInterval') &&
          node.arguments.length >= 1 &&
          !t.isArrowFunctionExpression(node.arguments[0]) &&
          !t.isFunctionExpression(node.arguments[0]) &&
          !t.isIdentifier(node.arguments[0]));

      if (isEvalSink && node.arguments.length >= 1) {
        const arg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(arg, 'injection');
        if (taint?.tainted) {
          const r4 = SAST_RULE_MAP.get('SAST-004')!;
          findings.push({
            ruleId: r4.id,
            scanner: 'sast',
            title: `Code Injection via ${full}()`,
            description: `${r4.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${full}().`,
            severity: r4.defaultSeverity,
            confidence: scoreFindingConfidence(r4.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${full}(...)`),
            remediation: r4.remediation,
            fingerprintDiscriminator: `${r4.id}:${full}:${line}`,
            metadata: { sink: full, source: taint.sourceName, path: taint.propagationPath },
          });
        } else if (!t.isStringLiteral(arg) && (full === 'eval' || obj === 'vm')) {
          const r5 = SAST_RULE_MAP.get('SAST-005')!;
          findings.push({
            ruleId: r5.id,
            scanner: 'sast',
            title: `Unsafe dynamic ${full}()`,
            description: r5.description,
            severity: r5.defaultSeverity,
            confidence: scoreFindingConfidence(r5.defaultConfidence, file),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${full}(...)`),
            remediation: r5.remediation,
            fingerprintDiscriminator: `${r5.id}:${full}:${line}`,
          });
        }
      }
    },

    NewExpression(nodePath) {
      const node = nodePath.node;
      if (!t.isIdentifier(node.callee, { name: 'Function' }) || node.arguments.length === 0) return;
      const line = node.loc?.start.line ?? 1;
      const col = node.loc?.start.column ?? 0;
      const lastArg = node.arguments[node.arguments.length - 1];
      const taint = tracker.evaluateNodeTaint(lastArg, 'injection');

      if (taint?.tainted) {
        const r4 = SAST_RULE_MAP.get('SAST-004')!;
        findings.push({
          ruleId: r4.id,
          scanner: 'sast',
          title: 'Code Injection via new Function()',
          description: `${r4.description} Flow: ${taint.propagationPath.join(' -> ')} -> new Function().`,
          severity: r4.defaultSeverity,
          confidence: scoreFindingConfidence(r4.defaultConfidence, file, taint),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? 'new Function(...)'),
          remediation: r4.remediation,
          fingerprintDiscriminator: `${r4.id}:Function:${line}`,
        });
      } else if (!t.isStringLiteral(lastArg)) {
        const r5 = SAST_RULE_MAP.get('SAST-005')!;
        findings.push({
          ruleId: r5.id,
          scanner: 'sast',
          title: 'Unsafe dynamic new Function()',
          description: r5.description,
          severity: r5.defaultSeverity,
          confidence: scoreFindingConfidence(r5.defaultConfidence, file),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? 'new Function(...)'),
          remediation: r5.remediation,
          fingerprintDiscriminator: `${r5.id}:Function:${line}`,
        });
      }
    },
  });

  return findings;
}
