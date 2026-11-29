// src/scanners/secrets/detectors/genericDetector.ts
// Detects hardcoded password/credential assignments and custom user-configured patterns.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { CustomSecretRule, RawSecretMatch } from '../types';
import {
  compileSafeCustomRegex,
  forEachLineChunk,
  MAX_CUSTOM_MATCHES_PER_CHUNK,
  MAX_LINE_SCAN_LENGTH,
} from '../utils/regexSafety';

const PASSWORD_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|db_pass|admin_pass)[A-Za-z0-9_.-]*)['"]?\s*[:=]\s*['"`]([^'"`\r\n]{6,128})['"`]/gi;

const CREDENTIAL_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:api_?key|secret_?key|access_?token|refresh_?token|auth_?token|client_?secret|private_?key|signing_?key)[A-Za-z0-9_.-]*)['"]?\s*[:=]\s*['"`]([^'"`\r\n]{8,160})['"`]/gi;

const ENV_ASSIGNMENT_RE = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/;
const ENV_PASSWORD_KEY_RE = /(?:PASSWORD|PASSWD|PWD|DB_PASS|ADMIN_PASS)/i;
const ENV_CREDENTIAL_KEY_RE =
  /(?:API_?KEY|SECRET_?KEY|ACCESS_?TOKEN|REFRESH_?TOKEN|AUTH_?TOKEN|CLIENT_?SECRET|PRIVATE_?KEY|SIGNING_?KEY|WEBHOOK_?SECRET)/i;

const YAML_MAPPING_RE = /^\s*(?:-\s+)?['"]?([A-Za-z0-9_.-]+)['"]?\s*:\s*(.+)$/;
const YAML_PASSWORD_KEY_RE = /(?:password|passwd|pwd|db_pass|admin_pass)/i;
const YAML_CREDENTIAL_KEY_RE =
  /(?:api_?key|secret_?key|access_?token|refresh_?token|auth_?token|client_?secret|private_?key|signing_?key|webhook_?secret)/i;

function parseEnvValue(
  rawValue: string,
  lines: readonly string[],
  startIndex: number
): { value: string; nextIndex: number } {
  const trimmed = rawValue.trim();
  if (!trimmed) return { value: '', nextIndex: startIndex };

  const quote = trimmed[0];
  if (quote === '"' || quote === "'") {
    let buf = trimmed.slice(1);
    let idx = startIndex;
    const maxLines = Math.min(lines.length - 1, startIndex + 32);

    while (true) {
      let escaped = false;
      for (let i = 0; i < buf.length; i++) {
        const ch = buf[i];
        if (escaped) {
          escaped = false;
          continue;
        }
        if (ch === '\\' && quote === '"') {
          escaped = true;
          continue;
        }
        if (ch === quote) {
          return { value: buf.slice(0, i), nextIndex: idx };
        }
      }
      if (idx >= maxLines) {
        return { value: buf.trim(), nextIndex: idx };
      }
      idx++;
      buf += '\n' + lines[idx];
    }
  }

  // Unquoted value: strip inline comment preceded by whitespace
  const unquoted = trimmed.replace(/\s+#.*$/, '').trim();
  return { value: unquoted, nextIndex: startIndex };
}

function parseYamlUnquotedScalar(rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!trimmed) return null;
  if (
    trimmed.startsWith('"') ||
    trimmed.startsWith("'") ||
    trimmed === '|' ||
    trimmed === '>' ||
    trimmed === '|-' ||
    trimmed === '>-' ||
    trimmed.startsWith('&') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('{') ||
    trimmed.startsWith('[')
  ) {
    return null;
  }

  const cleaned = trimmed.replace(/\s+#.*$/, '').trim();
  if (!cleaned) return null;
  const lower = cleaned.toLowerCase();
  if (lower === 'null' || lower === '~' || lower === 'true' || lower === 'false') {
    return null;
  }
  if (/^\$\{.+\}$/.test(cleaned) || /^\{\{.+\}\}$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function detectGenericSecrets(
  lines: readonly string[],
  isEnvFile: boolean,
  customRules: readonly CustomSecretRule[] = [],
  isYamlFile = false,
  onTruncatedLine?: (lineNumber: number) => void,
  chunkControl?: { abortSignal?: AbortSignal; deadlineAt?: number; onAborted?: () => void }
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const pwdRule = SECRET_RULE_MAP.get('SEC-SECRET-017');
  const credRule = SECRET_RULE_MAP.get('SEC-SECRET-018');
  const customDefaultRule = SECRET_RULE_MAP.get('SEC-SECRET-021');
  const seen = new Set<string>();
  const seenIndexByPos = new Map<string, number>();

  const compiledCustom = customRules.map((cr) => ({
    rule: cr,
    regex: compileSafeCustomRegex(cr.pattern, cr.flags),
  }));

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const trimmed = line.trim();

    if (isEnvFile && trimmed && !trimmed.startsWith('#')) {
      const envMatch = ENV_ASSIGNMENT_RE.exec(trimmed);
      if (envMatch) {
        const key = envMatch[1];
        const { value: val, nextIndex } = parseEnvValue(envMatch[2], lines, i);
        const isTemplateVar = /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(val);
        if (!isTemplateVar) {
          if (ENV_PASSWORD_KEY_RE.test(key) && pwdRule && val.length >= 6 && val.length <= 256) {
            const dedupKey = `${pwdRule.id}:${i + 1}:${key}:${val}`;
            if (!seen.has(dedupKey)) {
              seen.add(dedupKey);
              matches.push({
                ruleId: pwdRule.id,
                title: pwdRule.name,
                description: pwdRule.description,
                severity: 'medium',
                baseConfidence: 'medium',
                matchedValue: val,
                variableName: key,
                startLine: i + 1,
                lineText: line,
                remediation: pwdRule.remediation,
                discriminator: `env-pwd:${key}:${i + 1}`,
              });
            }
          } else if (ENV_CREDENTIAL_KEY_RE.test(key) && credRule && val.length >= 8 && val.length <= 256) {
            const dedupKey = `${credRule.id}:${i + 1}:${key}:${val}`;
            if (!seen.has(dedupKey)) {
              seen.add(dedupKey);
              matches.push({
                ruleId: credRule.id,
                title: credRule.name,
                description: credRule.description,
                severity: 'medium',
                baseConfidence: 'medium',
                matchedValue: val,
                variableName: key,
                startLine: i + 1,
                lineText: line,
                remediation: credRule.remediation,
                discriminator: `env-cred:${key}:${i + 1}`,
              });
            }
          }
        }
        i = nextIndex;
        continue;
      }
    }

    if (!isEnvFile) {
      if (isYamlFile && trimmed && !trimmed.startsWith('#') && trimmed !== '---' && trimmed !== '...') {
        const yamlMatch = YAML_MAPPING_RE.exec(line);
        if (yamlMatch) {
          const key = yamlMatch[1];
          const val = parseYamlUnquotedScalar(yamlMatch[2]);
          if (val !== null) {
            if (YAML_PASSWORD_KEY_RE.test(key) && pwdRule && val.length >= 6 && val.length <= 128) {
              const dedupKey = `${pwdRule.id}:${i + 1}:${key}:${val}`;
              if (!seen.has(dedupKey)) {
                seen.add(dedupKey);
                matches.push({
                  ruleId: pwdRule.id,
                  title: pwdRule.name,
                  description: pwdRule.description,
                  severity: pwdRule.defaultSeverity,
                  baseConfidence: 'medium',
                  matchedValue: val,
                  variableName: key,
                  startLine: i + 1,
                  startColumn: line.indexOf(key),
                  lineText: line.length > MAX_LINE_SCAN_LENGTH ? line.slice(0, MAX_LINE_SCAN_LENGTH) : line,
                  remediation: pwdRule.remediation,
                  discriminator: `yaml-pwd:${key}:${i + 1}`,
                });
              }
            } else if (YAML_CREDENTIAL_KEY_RE.test(key) && credRule && val.length >= 8 && val.length <= 160) {
              const dedupKey = `${credRule.id}:${i + 1}:${key}:${val}`;
              if (!seen.has(dedupKey)) {
                seen.add(dedupKey);
                matches.push({
                  ruleId: credRule.id,
                  title: credRule.name,
                  description: credRule.description,
                  severity: credRule.defaultSeverity,
                  baseConfidence: 'medium',
                  matchedValue: val,
                  variableName: key,
                  startLine: i + 1,
                  startColumn: line.indexOf(key),
                  lineText: line.length > MAX_LINE_SCAN_LENGTH ? line.slice(0, MAX_LINE_SCAN_LENGTH) : line,
                  remediation: credRule.remediation,
                  discriminator: `yaml-cred:${key}:${i + 1}`,
                });
              }
            }
          }
        }
      }

      const { truncated, aborted } = forEachLineChunk(
        line,
        (chunk, offset) => {
          if (pwdRule) {
            PASSWORD_ASSIGNMENT_RE.lastIndex = 0;
            let m: RegExpExecArray | null;
            while ((m = PASSWORD_ASSIGNMENT_RE.exec(chunk)) !== null) {
              const absCol = offset + m.index;
              const posKey = `${pwdRule.id}:${i + 1}:${absCol}`;
              const existingIdx = seenIndexByPos.get(posKey);
              if (existingIdx !== undefined && m[2].length <= matches[existingIdx].matchedValue.length) {
                continue;
              }
              const entry: RawSecretMatch = {
                ruleId: pwdRule.id,
                title: pwdRule.name,
                description: pwdRule.description,
                severity: pwdRule.defaultSeverity,
                baseConfidence: 'medium',
                matchedValue: m[2],
                variableName: m[1],
                startLine: i + 1,
                startColumn: absCol,
                lineText: line.length > MAX_LINE_SCAN_LENGTH ? chunk : line,
                remediation: pwdRule.remediation,
                discriminator: `pwd:${m[1]}:${i + 1}:${absCol}`,
              };
              if (existingIdx !== undefined) {
                matches[existingIdx] = entry;
              } else {
                seenIndexByPos.set(posKey, matches.length);
                matches.push(entry);
              }
            }
          }

          if (credRule) {
            CREDENTIAL_ASSIGNMENT_RE.lastIndex = 0;
            let m: RegExpExecArray | null;
            while ((m = CREDENTIAL_ASSIGNMENT_RE.exec(chunk)) !== null) {
              const absCol = offset + m.index;
              const posKey = `${credRule.id}:${i + 1}:${absCol}`;
              const existingIdx = seenIndexByPos.get(posKey);
              if (existingIdx !== undefined && m[2].length <= matches[existingIdx].matchedValue.length) {
                continue;
              }
              const entry: RawSecretMatch = {
                ruleId: credRule.id,
                title: credRule.name,
                description: credRule.description,
                severity: credRule.defaultSeverity,
                baseConfidence: 'medium',
                matchedValue: m[2],
                variableName: m[1],
                startLine: i + 1,
                startColumn: absCol,
                lineText: line.length > MAX_LINE_SCAN_LENGTH ? chunk : line,
                remediation: credRule.remediation,
                discriminator: `cred:${m[1]}:${i + 1}:${absCol}`,
              };
              if (existingIdx !== undefined) {
                matches[existingIdx] = entry;
              } else {
                seenIndexByPos.set(posKey, matches.length);
                matches.push(entry);
              }
            }
          }

          // Custom rules (bounded match iterations + safe zero-length advance)
          for (const { rule, regex } of compiledCustom) {
            regex.lastIndex = 0;
            let m: RegExpExecArray | null;
            let iterCount = 0;
            while (iterCount < MAX_CUSTOM_MATCHES_PER_CHUNK && (m = regex.exec(chunk)) !== null) {
              iterCount++;
              const val = m[1] ?? m[0];
              if (val) {
                const absCol = offset + m.index;
                const ruleId = rule.id ?? customDefaultRule?.id ?? 'SEC-SECRET-021';
                const posKey = `${ruleId}:${i + 1}:${absCol}`;
                const existingIdx = seenIndexByPos.get(posKey);
                if (existingIdx === undefined || val.length > matches[existingIdx].matchedValue.length) {
                  const entry: RawSecretMatch = {
                    ruleId,
                    title: rule.name,
                    description: `Matched custom secret pattern "${rule.name}".`,
                    severity: rule.severity ?? customDefaultRule?.defaultSeverity ?? 'high',
                    baseConfidence: rule.confidence ?? 'medium',
                    matchedValue: val,
                    startLine: i + 1,
                    startColumn: absCol,
                    lineText: line.length > MAX_LINE_SCAN_LENGTH ? chunk : line,
                    remediation: rule.remediation ?? customDefaultRule?.remediation ?? 'Remove matched secret.',
                    discriminator: `custom:${rule.id ?? rule.name}:${i + 1}:${absCol}`,
                  };
                  if (existingIdx !== undefined) {
                    matches[existingIdx] = entry;
                  } else {
                    seenIndexByPos.set(posKey, matches.length);
                    matches.push(entry);
                  }
                }
              }
              if (m.index === regex.lastIndex) regex.lastIndex++;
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
  }

  return matches;
}
