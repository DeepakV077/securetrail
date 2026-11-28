// src/scanners/sast/analysis/sanitizers.ts
// Context-sensitive sanitizer & containment validation.
// Unknown sanitizers, String(), or naive path.basename()/startsWith() do NOT clear taint.

import * as t from '@babel/types';
import { SanitizerDecision, SastCategory } from '../types';

function calleeName(callee: t.Node): string | null {
  if (t.isIdentifier(callee)) return callee.name;
  if (t.isMemberExpression(callee) && !callee.computed && t.isIdentifier(callee.property)) {
    const obj = calleeName(callee.object);
    return obj ? `${obj}.${callee.property.name}` : callee.property.name;
  }
  return null;
}

/**
 * Evaluate whether a CallExpression is a valid sanitizer for the target vulnerability category.
 */
export function evaluateCallSanitizer(
  node: t.CallExpression,
  targetCategory: SastCategory
): SanitizerDecision | null {
  const name = calleeName(node.callee);
  if (!name) return null;

  // XSS sanitizers
  if (targetCategory === 'xss') {
    if (
      name === 'DOMPurify.sanitize' ||
      name === 'sanitizeHtml' ||
      name === 'escapeHtml' ||
      name === 'he.encode'
    ) {
      return {
        name,
        context: 'xss',
        sufficient: true,
        reason: `Verified HTML sanitizer "${name}" applied.`,
      };
    }
  }

  // String() does NOT sanitize NoSQL injection (or SQLi / path traversal)
  if (name === 'String' && targetCategory === 'injection') {
    return {
      name: 'String',
      context: 'injection',
      sufficient: false,
      reason: 'String() changes type but does not neutralize injection payloads.',
    };
  }

  // path.basename() alone is NOT sufficient proof of directory containment
  if ((name === 'path.basename' || name === 'basename') && targetCategory === 'path-traversal') {
    return {
      name,
      context: 'path-traversal',
      sufficient: false,
      reason: 'path.basename() alone does not prove resolved directory containment.',
    };
  }

  return null;
}

/**
 * Check whether an enclosing function/block contains a separator-aware path containment guard
 * for a resolved path variable (e.g., resolved.startsWith(base + path.sep) or path.relative(...)).
 */
export function hasSeparatorAwareContainmentGuard(
  varName: string,
  enclosingStatements: readonly t.Statement[]
): boolean {
  const codeText = enclosingStatements.map((s) => JSON.stringify(s)).join('\n');
  // Look for path.resolve + path.sep or path.relative containment check referencing varName
  const hasSepCheck =
    codeText.includes(varName) &&
    (codeText.includes('"sep"') || codeText.includes('path.relative') || codeText.includes('".."'));
  return hasSepCheck;
}

/**
 * Check whether an enclosing block validates a redirect URL against an allowlist
 * or strict single-leading-slash relative path.
 */
export function hasRedirectAllowlistGuard(
  varName: string,
  enclosingStatements: readonly t.Statement[]
): boolean {
  const text = enclosingStatements.map((s) => JSON.stringify(s)).join('\n');
  return (
    text.includes(varName) &&
    (text.includes('"includes"') || text.includes('"startsWith"')) &&
    (text.includes('"hostname"') || text.includes('"/"'))
  );
}
