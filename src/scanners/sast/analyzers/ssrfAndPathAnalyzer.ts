// src/scanners/sast/analyzers/ssrfAndPathAnalyzer.ts
// Implements SAST-010 (SSRF) and SAST-011 (Path Traversal with separator-aware containment).

import traverse, { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { RawFinding } from '../../../core/findings/finding';
import { redactEvidence } from '../../../utils/redaction/redactor';
import { scoreFindingConfidence } from '../analysis/confidence';
import { hasSeparatorAwareContainmentGuard } from '../analysis/sanitizers';
import { TaintTracker } from '../analysis/taintTracker';
import { SAST_RULE_MAP } from '../rules/sastRules';
import { ParsedSastFile } from '../types';

const FS_PATH_METHODS = new Set([
  'readFile', 'readFileSync', 'writeFile', 'writeFileSync',
  'appendFile', 'appendFileSync', 'createReadStream', 'createWriteStream',
  'unlink', 'unlinkSync', 'rm', 'rmSync', 'stat', 'statSync',
]);

function getEnclosingStatements(nodePath: NodePath): t.Statement[] {
  const fnParent = nodePath.getFunctionParent();
  if (fnParent && t.isBlockStatement(fnParent.node.body)) {
    return fnParent.node.body.body;
  }
  return [];
}

export function analyzeSsrfAndPaths(file: ParsedSastFile, tracker: TaintTracker): RawFinding[] {
  if (!file.ast) return [];
  const findings: RawFinding[] = [];

  traverse(file.ast, {
    CallExpression(nodePath) {
      const node = nodePath.node;
      const line = node.loc?.start.line ?? 1;
      const col = node.loc?.start.column ?? 0;

      const calleeName = t.isIdentifier(node.callee)
        ? node.callee.name
        : t.isMemberExpression(node.callee) &&
            !node.callee.computed &&
            t.isIdentifier(node.callee.object) &&
            t.isIdentifier(node.callee.property)
          ? `${node.callee.object.name}.${node.callee.property.name}`
          : '';

      if (!calleeName || node.arguments.length === 0) return;

      // SAST-010: SSRF via fetch / axios / http.request / https.request
      const isHttpClient =
        calleeName === 'fetch' ||
        calleeName === 'axios' ||
        calleeName.startsWith('axios.') ||
        calleeName === 'http.get' ||
        calleeName === 'http.request' ||
        calleeName === 'https.get' ||
        calleeName === 'https.request';

      if (isHttpClient) {
        const urlArg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(urlArg, 'ssrf');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-010')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Potential SSRF via ${calleeName}()`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${calleeName}(). Static analysis cannot verify runtime DNS/redirect resolution.`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${calleeName}(...)`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${calleeName}:${line}`,
            metadata: { sink: calleeName, source: taint.sourceName, path: taint.propagationPath },
          });
        }
      }

      // SAST-011: Path Traversal via fs.* or res.sendFile
      const [obj, prop] = calleeName.split('.');
      const isPathSink =
        (obj === 'fs' && prop && FS_PATH_METHODS.has(prop)) ||
        (obj === 'res' && prop === 'sendFile');

      if (isPathSink) {
        const pathArg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(pathArg, 'path-traversal');
        if (taint?.tainted) {
          const varName = t.isIdentifier(pathArg) ? pathArg.name : '';
          const hasGuard = varName && hasSeparatorAwareContainmentGuard(varName, getEnclosingStatements(nodePath));

          if (!hasGuard) {
            const rule = SAST_RULE_MAP.get('SAST-011')!;
            findings.push({
              ruleId: rule.id,
              scanner: 'sast',
              title: `Path Traversal via ${calleeName}()`,
              description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${calleeName}().${taint.sanitizer ? ` Note: ${taint.sanitizer.reason}` : ''}`,
              severity: rule.defaultSeverity,
              confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
              location: { file: file.filePath, startLine: line, startColumn: col },
              evidence: redactEvidence(file.lines[line - 1] ?? `${calleeName}(...)`),
              remediation: rule.remediation,
              fingerprintDiscriminator: `${rule.id}:${calleeName}:${line}`,
              metadata: { sink: calleeName, source: taint.sourceName, path: taint.propagationPath },
            });
          }
        }
      }
    },
  });

  return findings;
}
