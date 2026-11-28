// src/scanners/secrets/detectors/privateKeyDetector.ts
// Detects PEM-encoded SSH, RSA, EC, DSA, OpenSSH, and PGP private key blocks.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';

const BEGIN_PRIVATE_KEY_RE =
  /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY)-----/;
const END_PRIVATE_KEY_RE =
  /-----END ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY)-----/;

export function detectPrivateKeys(lines: readonly string[]): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const rule = SECRET_RULE_MAP.get('SEC-SECRET-016');
  if (!rule) return matches;

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const beginMatch = BEGIN_PRIVATE_KEY_RE.exec(line);
    if (!beginMatch) {
      i++;
      continue;
    }

    const startLine = i + 1;
    let endLine = startLine;
    const blockLines: string[] = [line];

    // Look ahead for matching END header (bounded to 200 lines)
    const maxLookahead = Math.min(lines.length, i + 200);
    if (!END_PRIVATE_KEY_RE.test(line)) {
      for (let j = i + 1; j < maxLookahead; j++) {
        blockLines.push(lines[j]);
        endLine = j + 1;
        if (END_PRIVATE_KEY_RE.test(lines[j])) {
          break;
        }
      }
    }

    const keyType = beginMatch[1] || 'PRIVATE KEY';
    matches.push({
      ruleId: rule.id,
      title: `Exposed ${keyType} block`,
      description: rule.description,
      severity: rule.defaultSeverity,
      baseConfidence: 'high',
      matchedValue: blockLines.join('\n'),
      startLine,
      endLine,
      startColumn: beginMatch.index,
      lineText: line,
      remediation: rule.remediation,
      discriminator: `private-key:${startLine}`,
    });

    i = endLine;
  }

  return matches;
}
