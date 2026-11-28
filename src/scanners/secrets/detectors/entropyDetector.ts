// src/scanners/secrets/detectors/entropyDetector.ts
// Shannon entropy detection for high-entropy hex and Base64 tokens in credential contexts.
// Entropy alone never produces a critical finding.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { extractVariableName } from '../utils/contextAnalyzer';
import { MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';

export const DEFAULT_HEX_ENTROPY_THRESHOLD = 3.0;
export const DEFAULT_BASE64_ENTROPY_THRESHOLD = 4.3;

const HEX_TOKEN_RE = /['"`]([a-f0-9]{32,64})['"`]/gi;
const BASE64_TOKEN_RE = /['"`]([A-Za-z0-9+/=_-]{24,88})['"`]/g;
const SECRET_CONTEXT_KEY_RE =
  /(?:secret|token|key|auth|pass|credential|salt|hmac|signing|bearer|private)/i;

/**
 * Compute Shannon entropy (bits per character) of a string.
 */
export function calculateShannonEntropy(input: string): number {
  if (!input || input.length === 0) return 0;

  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }

  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function detectHighEntropySecrets(
  lines: readonly string[],
  hexThreshold = DEFAULT_HEX_ENTROPY_THRESHOLD,
  base64Threshold = DEFAULT_BASE64_ENTROPY_THRESHOLD
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const hexRule = SECRET_RULE_MAP.get('SEC-SECRET-020');
  const b64Rule = SECRET_RULE_MAP.get('SEC-SECRET-019');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > MAX_LINE_SCAN_LENGTH) continue;

    // Require secret-related variable/field context to avoid flagging UUIDs, CSS hashes, etc.
    const varName = extractVariableName(line);
    const hasSecretContext = Boolean(varName && SECRET_CONTEXT_KEY_RE.test(varName));
    if (!hasSecretContext) continue;

    if (hexRule) {
      HEX_TOKEN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = HEX_TOKEN_RE.exec(line)) !== null) {
        const token = m[1];
        const entropy = calculateShannonEntropy(token);
        if (entropy >= hexThreshold) {
          matches.push({
            ruleId: hexRule.id,
            title: hexRule.name,
            description: hexRule.description,
            severity: 'medium', // Never critical from entropy alone
            baseConfidence: 'low',
            matchedValue: token,
            variableName: varName,
            startLine: i + 1,
            startColumn: m.index,
            lineText: line,
            remediation: hexRule.remediation,
            discriminator: `entropy-hex:${varName}:${i + 1}`,
          });
        }
      }
    }

    if (b64Rule) {
      BASE64_TOKEN_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = BASE64_TOKEN_RE.exec(line)) !== null) {
        const token = m[1];
        // Skip pure hex already handled above
        if (/^[a-f0-9]+$/i.test(token)) continue;
        // Skip URLs or file paths
        if (token.includes('://') || token.startsWith('/')) continue;

        const entropy = calculateShannonEntropy(token);
        if (entropy >= base64Threshold) {
          matches.push({
            ruleId: b64Rule.id,
            title: b64Rule.name,
            description: b64Rule.description,
            severity: 'medium', // Never critical from entropy alone
            baseConfidence: 'low',
            matchedValue: token,
            variableName: varName,
            startLine: i + 1,
            startColumn: m.index,
            lineText: line,
            remediation: b64Rule.remediation,
            discriminator: `entropy-b64:${varName}:${i + 1}`,
          });
        }
      }
    }
  }

  return matches;
}
