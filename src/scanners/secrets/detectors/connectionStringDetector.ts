// src/scanners/secrets/detectors/connectionStringDetector.ts
// Detects database connection strings with embedded credentials.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { forEachLineChunk, MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';

const DB_URI_RE =
  /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/)([^:\s/@'"`]+):([^@\s'"`]+)@([^\s'"`]+)/gi;

export function detectConnectionStrings(
  lines: readonly string[],
  onTruncatedLine?: (lineNumber: number) => void,
  chunkControl?: { abortSignal?: AbortSignal; deadlineAt?: number; onAborted?: () => void }
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const rule = SECRET_RULE_MAP.get('SEC-SECRET-013');
  if (!rule) return matches;

  const seenIndexByPos = new Map<string, number>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    const { truncated, aborted } = forEachLineChunk(
      line,
      (chunk, offset) => {
        DB_URI_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = DB_URI_RE.exec(chunk)) !== null) {
          const password = m[3];
          if (!password || password.length < 2) continue;

          const absCol = offset + m.index;
          const posKey = `${rule.id}:${i + 1}:${absCol}`;
          const existingIdx = seenIndexByPos.get(posKey);
          if (existingIdx !== undefined && password.length <= matches[existingIdx].matchedValue.length) {
            continue;
          }

          const entry: RawSecretMatch = {
            ruleId: rule.id,
            title: 'Database connection string with embedded credentials',
            description: rule.description,
            severity: rule.defaultSeverity,
            baseConfidence: 'high',
            matchedValue: password,
            startLine: i + 1,
            startColumn: absCol,
            lineText: line.length > MAX_LINE_SCAN_LENGTH ? chunk : line,
            remediation: rule.remediation,
            discriminator: `db-uri:${i + 1}:${absCol}`,
          };

          if (existingIdx !== undefined) {
            matches[existingIdx] = entry;
          } else {
            seenIndexByPos.set(posKey, matches.length);
            matches.push(entry);
          }
        }
      },
      { abortSignal: chunkControl?.abortSignal, deadlineAt: chunkControl?.deadlineAt }
    );

    if (aborted) {
      chunkControl?.onAborted?.();
      break;
    }
    if (truncated) {
      onTruncatedLine?.(i + 1);
    }
  }

  return matches;
}
