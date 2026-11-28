// src/scanners/secrets/detectors/connectionStringDetector.ts
// Detects database connection strings with embedded credentials.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';

const DB_URI_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/)([^:\s/@'"`]+):([^@\s'"`]+)@([^\s'"`]+)/gi;

export function detectConnectionStrings(lines: readonly string[]): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const rule = SECRET_RULE_MAP.get('SEC-SECRET-013');
  if (!rule) return matches;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > MAX_LINE_SCAN_LENGTH) continue;

    DB_URI_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = DB_URI_RE.exec(line)) !== null) {
      const password = m[3];
      if (!password || password.length < 2) continue;

      matches.push({
        ruleId: rule.id,
        title: 'Database connection string with embedded credentials',
        description: rule.description,
        severity: rule.defaultSeverity,
        baseConfidence: 'high',
        matchedValue: password,
        startLine: i + 1,
        startColumn: m.index,
        lineText: line,
        remediation: rule.remediation,
        discriminator: `db-uri:${i + 1}:${m.index}`,
      });
    }
  }

  return matches;
}
