// src/scanners/sast/analyzers/appSecurityAnalyzer.ts
// Contextual & structural rules: SAST-012 (Insecure Deserialization), SAST-013 (Weak Crypto),
// SAST-014 (Insecure Randomness), SAST-015 (TLS/Cookie Config), SAST-016 (Permissive CORS).

import traverse from '@babel/traverse';
import * as t from '@babel/types';
import { RawFinding } from '../../../core/findings/finding';
import { redactEvidence } from '../../../utils/redaction/redactor';
import { scoreFindingConfidence } from '../analysis/confidence';
import { SAST_RULE_MAP } from '../rules/sastRules';
import { ParsedSastFile } from '../types';

const SECURITY_RANDOM_CONTEXT_RE = /(?:token|secret|session|key|nonce|otp|csrf|password|salt|auth)/i;
const PASSWORD_AUTH_CRYPTO_RE = /(?:pass|pwd|secret|token|auth|sign|hmac|jwt|session)/i;

export function analyzeAppSecurity(file: ParsedSastFile): RawFinding[] {
  if (!file.ast) return [];
  const findings: RawFinding[] = [];

  traverse(file.ast, {
    CallExpression(nodePath) {
      const node = nodePath.node;
      const line = node.loc?.start.line ?? 1;
      const col = node.loc?.start.column ?? 0;

      // SAST-016: cors({ origin: '*', credentials: true }) — handles both cors(...) and obj.cors(...)
      const isCorsCall =
        t.isIdentifier(node.callee, { name: 'cors' }) ||
        (t.isMemberExpression(node.callee) &&
          !node.callee.computed &&
          t.isIdentifier(node.callee.property, { name: 'cors' }));

      if (isCorsCall) {
        const opt = node.arguments[0];
        if (t.isObjectExpression(opt)) {
          const hasWildcard = opt.properties.some(
            (p) =>
              t.isObjectProperty(p) &&
              t.isIdentifier(p.key, { name: 'origin' }) &&
              t.isStringLiteral(p.value, { value: '*' })
          );
          if (hasWildcard) {
            const hasCreds = opt.properties.some(
              (p) =>
                t.isObjectProperty(p) &&
                t.isIdentifier(p.key, { name: 'credentials' }) &&
                t.isBooleanLiteral(p.value, { value: true })
            );
            const rule = SAST_RULE_MAP.get('SAST-016')!;
            findings.push({
              ruleId: rule.id,
              scanner: 'sast',
              title: hasCreds
                ? 'Permissive wildcard CORS with credentials enabled'
                : 'Permissive wildcard CORS origin (*)',
              description: rule.description,
              severity: hasCreds ? 'high' : rule.defaultSeverity,
              confidence: scoreFindingConfidence(rule.defaultConfidence, file),
              location: { file: file.filePath, startLine: line, startColumn: col },
              evidence: redactEvidence(file.lines[line - 1] ?? 'cors({ origin: "*" })'),
              remediation: rule.remediation,
              fingerprintDiscriminator: `${rule.id}:cors:${line}`,
            });
          }
        }
      }

      if (!t.isMemberExpression(node.callee) || node.callee.computed || !t.isIdentifier(node.callee.property)) {
        return;
      }
      const obj = t.isIdentifier(node.callee.object) ? node.callee.object.name : '';
      const prop = node.callee.property.name;

      // SAST-012: Insecure Deserialization (distinct from ordinary JSON.parse)
      if (
        (prop === 'unserialize' && obj !== 'JSON') ||
        ((obj === 'yaml' || obj === 'jsYaml') && prop === 'load' && node.arguments.length === 1)
      ) {
        const rule = SAST_RULE_MAP.get('SAST-012')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'sast',
          title: `Insecure deserialization via ${obj}.${prop}()`,
          description: rule.description,
          severity: rule.defaultSeverity,
          confidence: scoreFindingConfidence(rule.defaultConfidence, file),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? `${obj}.${prop}(...)`),
          remediation: rule.remediation,
          fingerprintDiscriminator: `${rule.id}:${obj}.${prop}:${line}`,
        });
      }

      // SAST-013: Weak Cryptography (createCipher or md5/sha1 in password/auth context)
      if (obj === 'crypto' && prop === 'createCipher') {
        const rule = SAST_RULE_MAP.get('SAST-013')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'sast',
          title: 'Deprecated crypto.createCipher() usage',
          description: 'crypto.createCipher() uses weak key derivation (MD5 without salt/IV). Use createCipheriv().',
          severity: 'high',
          confidence: scoreFindingConfidence('high', file),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? 'crypto.createCipher(...)'),
          remediation: rule.remediation,
          fingerprintDiscriminator: `${rule.id}:createCipher:${line}`,
        });
      }

      if (
        obj === 'crypto' &&
        (prop === 'createHash' || prop === 'createHmac') &&
        t.isStringLiteral(node.arguments[0]) &&
        /^(?:md5|sha1)$/i.test(node.arguments[0].value)
      ) {
        const lineText = file.lines[line - 1] ?? '';
        const isSecurityContext = PASSWORD_AUTH_CRYPTO_RE.test(lineText);
        if (isSecurityContext) {
          const rule = SAST_RULE_MAP.get('SAST-013')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Weak hash algorithm (${node.arguments[0].value}) in security context`,
            description: rule.description,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence('high', file),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(lineText),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${node.arguments[0].value}:${line}`,
          });
        }
      }

      // SAST-014: Math.random() in security-sensitive context
      if (obj === 'Math' && prop === 'random') {
        const lineText = file.lines[line - 1] ?? '';
        if (SECURITY_RANDOM_CONTEXT_RE.test(lineText)) {
          const rule = SAST_RULE_MAP.get('SAST-014')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: 'Insecure randomness (Math.random) in security context',
            description: rule.description,
            severity: rule.defaultSeverity,
            confidence: scoreFindingConfidence(rule.defaultConfidence, file),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(lineText),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:random:${line}`,
          });
        }
      }
    },

    ObjectProperty(nodePath) {
      const { key, value } = nodePath.node;
      if (!t.isIdentifier(key)) return;
      const line = nodePath.node.loc?.start.line ?? 1;
      const col = nodePath.node.loc?.start.column ?? 0;

      // SAST-015: rejectUnauthorized: false OR httpOnly: false / secure: false
      if (key.name === 'rejectUnauthorized' && t.isBooleanLiteral(value, { value: false })) {
        const rule = SAST_RULE_MAP.get('SAST-015')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'sast',
          title: 'TLS certificate verification disabled (rejectUnauthorized: false)',
          description: rule.description,
          severity: 'critical',
          confidence: scoreFindingConfidence('high', file),
          location: { file: file.filePath, startLine: line, startColumn: col },
          evidence: redactEvidence(file.lines[line - 1] ?? 'rejectUnauthorized: false'),
          remediation: rule.remediation,
          fingerprintDiscriminator: `${rule.id}:tls:${line}`,
        });
      }

      if (
        (key.name === 'httpOnly' || key.name === 'secure') &&
        t.isBooleanLiteral(value, { value: false })
      ) {
        const lineText = file.lines[line - 1] ?? '';
        // Only flag if not guarded by a dev/non-prod ternary on the same line
        if (!/NODE_ENV/.test(lineText)) {
          const rule = SAST_RULE_MAP.get('SAST-015')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'sast',
            title: `Insecure cookie flag (${key.name}: false)`,
            description: rule.description,
            severity: 'medium',
            confidence: scoreFindingConfidence('medium', file),
            location: { file: file.filePath, startLine: line, startColumn: col },
            evidence: redactEvidence(lineText),
            remediation: rule.remediation,
            fingerprintDiscriminator: `${rule.id}:${key.name}:${line}`,
          });
        }
      }
    },
  });

  return findings;
}
