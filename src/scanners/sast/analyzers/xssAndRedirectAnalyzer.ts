// src/scanners/sast/analyzers/xssAndRedirectAnalyzer.ts
// Implements SAST-006 (DOM XSS), SAST-007 (React dangerouslySetInnerHTML),
// SAST-008 (Reflected Server XSS), and SAST-009 (Open Redirect).

import traverse, { NodePath } from '@babel/traverse';
import * as t from '@babel/types';
import { RawFinding } from '../../../core/findings/finding';
import { redactEvidence } from '../../../utils/redaction/redactor';
import { scoreFindingConfidence } from '../analysis/confidence';
import { hasRedirectAllowlistGuard } from '../analysis/sanitizers';
import { TaintTracker } from '../analysis/taintTracker';
import { SAST_RULE_MAP } from '../rules/sastRules';
import { ParsedSastFile } from '../types';

function getEnclosingStatements(nodePath: NodePath): t.Statement[] {
  const fnParent = nodePath.getFunctionParent();
  if (fnParent && t.isBlockStatement(fnParent.node.body)) {
    return fnParent.node.body.body;
  }
  return [];
}

export function analyzeXssAndRedirects(file: ParsedSastFile, tracker: TaintTracker): RawFinding[] {
  if (!file.ast) return [];
  const findings: RawFinding[] = [];

  traverse(file.ast, {
    AssignmentExpression(nodePath) {
      const { left, right } = nodePath.node;
      const line = nodePath.node.loc?.start.line ?? 1;
      const col = nodePath.node.loc?.start.column ?? 0;

      // SAST-006: el.innerHTML = tainted | el.outerHTML = tainted
      if (
        t.isMemberExpression(left) &&
        !left.computed &&
        t.isIdentifier(left.property) &&
        (left.property.name === 'innerHTML' || left.property.name === 'outerHTML')
      ) {
        const taint = tracker.evaluateNodeTaint(right, 'xss');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-006')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `DOM XSS via ${left.property.name} assignment`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${left.property.name}.`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${left.property.name} = ...`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${left.property.name}:${line}`,
            metadata: { sink: left.property.name, source: taint.sourceName, path: taint.propagationPath },
          });
        }
      }

      // SAST-009: window.location = tainted / window.location.href = tainted
      if (
        (t.isMemberExpression(left) &&
          t.isIdentifier(left.object, { name: 'window' }) &&
          t.isIdentifier(left.property, { name: 'location' })) ||
        (t.isMemberExpression(left) &&
          t.isMemberExpression(left.object) &&
          t.isIdentifier(left.object.property, { name: 'location' }) &&
          t.isIdentifier(left.property, { name: 'href' }))
      ) {
        const taint = tracker.evaluateNodeTaint(right, 'redirect');
        if (taint?.tainted) {
          const varName = t.isIdentifier(right) ? right.name : '';
          const guarded = varName && hasRedirectAllowlistGuard(varName, getEnclosingStatements(nodePath));
          if (!guarded) {
            const rule = SAST_RULE_MAP.get('SAST-009')!;
            findings.push({
              ruleId: rule.id,
              scanner: 'sast',
              title: 'DOM Open Redirect via window.location',
              description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> window.location.`,
              severity: rule.defaultSeverity,
              confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
              location: { file: file.filePath, startLine: line, startColumn: col },
              evidence: redactEvidence(file.lines[line - 1] ?? 'window.location = ...'),
              remediation: rule.remediation,
              fingerprintDiscriminator: `${rule.id}:location:${line}`,
              metadata: { sink: 'window.location', source: taint.sourceName, path: taint.propagationPath },
            });
          }
        }
      }
    },

    JSXAttribute(nodePath) {
      if (!t.isJSXIdentifier(nodePath.node.name, { name: 'dangerouslySetInnerHTML' })) return;
      const val = nodePath.node.value;
      if (!t.isJSXExpressionContainer(val) || !t.isObjectExpression(val.expression)) return;

      const htmlProp = val.expression.properties.find(
        (p) => t.isObjectProperty(p) && t.isIdentifier(p.key, { name: '__html' })
      ) as t.ObjectProperty | undefined;
      if (!htmlProp) return;

      const taint = tracker.evaluateNodeTaint(htmlProp.value, 'xss');
      // Only flag if tainted OR non-literal and not sanitized (evaluateNodeTaint returns null if DOMPurify.sanitize was used)
      const isSafeStatic = t.isStringLiteral(htmlProp.value);
      const isSanitized =
        t.isCallExpression(htmlProp.value) &&
        tracker.evaluateNodeTaint(htmlProp.value, 'xss') === null &&
        JSON.stringify(htmlProp.value.callee).includes('sanitize');

      if (taint?.tainted || (!isSafeStatic && !isSanitized)) {
        const line = nodePath.node.loc?.start.line ?? 1;
        const col = nodePath.node.loc?.start.column ?? 0;
        const rule = SAST_RULE_MAP.get('SAST-007')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'sast',
          title: 'React dangerouslySetInnerHTML without verified sanitization',
          description: taint?.tainted
            ? `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> dangerouslySetInnerHTML.`
            : rule.description,
          severity: rule.defaultSeverity,
          confidence: scoreFindingConfidence(taint?.tainted ? 'high' : 'medium', file, taint),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? 'dangerouslySetInnerHTML={{ __html: ... }}'),
          remediation: rule.remediation,
          fingerprintDiscriminator: `${rule.id}:jsx:${line}`,
        });
      }
    },

    CallExpression(nodePath) {
      const node = nodePath.node;
      const line = node.loc?.start.line ?? 1;
      const col = node.loc?.start.column ?? 0;
      if (!t.isMemberExpression(node.callee) || node.callee.computed || !t.isIdentifier(node.callee.property)) {
        return;
      }

      const objName = t.isIdentifier(node.callee.object) ? node.callee.object.name : '';
      const propName = node.callee.property.name;

      // SAST-006: document.write(...) / el.insertAdjacentHTML(...)
      if (
        ((objName === 'document' && (propName === 'write' || propName === 'writeln')) ||
          propName === 'insertAdjacentHTML') &&
        node.arguments.length >= 1
      ) {
        const htmlArg = propName === 'insertAdjacentHTML' ? node.arguments[1] : node.arguments[0];
        const taint = tracker.evaluateNodeTaint(htmlArg, 'xss');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-006')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `DOM XSS via ${propName}()`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${propName}().`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${propName}(...)`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${propName}:${line}`,
          });
        }
      }

      // SAST-008: res.send(tainted) / res.end(tainted)
      if ((objName === 'res' || objName === 'reply') && (propName === 'send' || propName === 'end')) {
        const bodyArg = node.arguments[0];
        const taint = tracker.evaluateNodeTaint(bodyArg, 'xss');
        if (taint?.tainted) {
          const rule = SAST_RULE_MAP.get('SAST-008')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Reflected Server XSS via ${objName}.${propName}()`,
            description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> ${objName}.${propName}().`,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(file.lines[line - 1] ?? `${objName}.${propName}(...)`),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${propName}:${line}`,
          });
        }
      }

      // SAST-009: res.redirect(tainted)
      if (objName === 'res' && propName === 'redirect' && node.arguments.length >= 1) {
        const urlArg = node.arguments[node.arguments.length - 1];
        const taint = tracker.evaluateNodeTaint(urlArg, 'redirect');
        if (taint?.tainted) {
          const varName = t.isIdentifier(urlArg) ? urlArg.name : '';
          const guarded = varName && hasRedirectAllowlistGuard(varName, getEnclosingStatements(nodePath));
          if (!guarded) {
            const rule = SAST_RULE_MAP.get('SAST-009')!;
            findings.push({
              ruleId: rule.id,
              scanner: 'sast',
              title: 'Open Redirect via res.redirect()',
              description: `${rule.description} Flow: ${taint.propagationPath.join(' -> ')} -> res.redirect().`,
              severity: rule.defaultSeverity,
              confidence: scoreFindingConfidence(rule.defaultConfidence, file, taint),
              location: { file: file.filePath, startLine: line, startColumn: col },
              evidence: redactEvidence(file.lines[line - 1] ?? 'res.redirect(...)'),
              remediation: rule.remediation,
              fingerprintDiscriminator: `${rule.id}:redirect:${line}`,
            });
          }
        }
      }
    },
  });

  return findings;
}
