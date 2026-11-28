// src/scanners/secrets/detectors/genericDetector.ts
// Detects hardcoded password/credential assignments and custom user-configured patterns.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { CustomSecretRule, RawSecretMatch } from '../types';
import { compileSafeCustomRegex, MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';

const PASSWORD_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|db_pass|admin_pass)[A-Za-z0-9_.-]*)\s*[:=]\s*['"`]([^'"`\r\n]{6,128})['"`]/gi;

const CREDENTIAL_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_.-]*(?:api_?key|secret_?key|access_?token|refresh_?token|auth_?token|client_?secret|private_?key|signing_?key)[A-Za-z0-9_.-]*)\s*[:=]\s*['"`]([^'"`\r\n]{8,160})['"`]/gi;

const ENV_PASSWORD_RE =
  /^([A-Z0-9_]*(?:PASSWORD|PASSWD|PWD)[A-Z0-9_]*)=([^\s#]{6,128})$/;

const ENV_CREDENTIAL_RE =
  /^([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|SIGNING_KEY)[A-Z0-9_]*)=([^\s#]{8,160})$/;

export function detectGenericSecrets(
  lines: readonly string[],
  isEnvFile: boolean,
  customRules: readonly CustomSecretRule[] = []
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const pwdRule = SECRET_RULE_MAP.get('SEC-SECRET-017');
  const credRule = SECRET_RULE_MAP.get('SEC-SECRET-018');
  const customDefaultRule = SECRET_RULE_MAP.get('SEC-SECRET-021');

  const compiledCustom = customRules.map((cr) => ({
    rule: cr,
    regex: compileSafeCustomRegex(cr.pattern, cr.flags),
  }));

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > MAX_LINE_SCAN_LENGTH) continue;
    const trimmed = line.trim();

    if (isEnvFile && trimmed && !trimmed.startsWith('#')) {
      const envPwd = ENV_PASSWORD_RE.exec(trimmed);
      if (envPwd && pwdRule) {
        const val = envPwd[2].replace(/^['"]|['"]$/g, '');
        if (val.length >= 6) {
          matches.push({
            ruleId: pwdRule.id,
            title: pwdRule.name,
            description: pwdRule.description,
            severity: 'medium',
            baseConfidence: 'medium',
            matchedValue: val,
            variableName: envPwd[1],
            startLine: i + 1,
            lineText: line,
            remediation: pwdRule.remediation,
            discriminator: `env-pwd:${envPwd[1]}:${i + 1}`,
          });
        }
      }

      const envCred = ENV_CREDENTIAL_RE.exec(trimmed);
      if (envCred && credRule) {
        const val = envCred[2].replace(/^['"]|['"]$/g, '');
        if (val.length >= 8) {
          matches.push({
            ruleId: credRule.id,
            title: credRule.name,
            description: credRule.description,
            severity: 'medium',
            baseConfidence: 'medium',
            matchedValue: val,
            variableName: envCred[1],
            startLine: i + 1,
            lineText: line,
            remediation: credRule.remediation,
            discriminator: `env-cred:${envCred[1]}:${i + 1}`,
          });
        }
      }
    }

    if (!isEnvFile) {
      if (pwdRule) {
        PASSWORD_ASSIGNMENT_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = PASSWORD_ASSIGNMENT_RE.exec(line)) !== null) {
          matches.push({
            ruleId: pwdRule.id,
            title: pwdRule.name,
            description: pwdRule.description,
            severity: pwdRule.defaultSeverity,
            baseConfidence: 'medium',
            matchedValue: m[2],
            variableName: m[1],
            startLine: i + 1,
            startColumn: m.index,
            lineText: line,
            remediation: pwdRule.remediation,
            discriminator: `pwd:${m[1]}:${i + 1}`,
          });
        }
      }

      if (credRule) {
        CREDENTIAL_ASSIGNMENT_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = CREDENTIAL_ASSIGNMENT_RE.exec(line)) !== null) {
          matches.push({
            ruleId: credRule.id,
            title: credRule.name,
            description: credRule.description,
            severity: credRule.defaultSeverity,
            baseConfidence: 'medium',
            matchedValue: m[2],
            variableName: m[1],
            startLine: i + 1,
            startColumn: m.index,
            lineText: line,
            remediation: credRule.remediation,
            discriminator: `cred:${m[1]}:${i + 1}`,
          });
        }
      }
    }

    // Custom rules
    for (const { rule, regex } of compiledCustom) {
      regex.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = regex.exec(line)) !== null) {
        const val = m[1] ?? m[0];
        if (!val) break;
        matches.push({
          ruleId: rule.id ?? customDefaultRule?.id ?? 'SEC-SECRET-021',
          title: rule.name,
          description: `Matched custom secret pattern "${rule.name}".`,
          severity: rule.severity ?? customDefaultRule?.defaultSeverity ?? 'high',
          baseConfidence: rule.confidence ?? 'medium',
          matchedValue: val,
          startLine: i + 1,
          startColumn: m.index,
          lineText: line,
          remediation: rule.remediation ?? customDefaultRule?.remediation ?? 'Remove matched secret.',
          discriminator: `custom:${rule.id ?? rule.name}:${i + 1}:${m.index}`,
        });
        if (m.index === regex.lastIndex) regex.lastIndex++;
      }
    }
  }

  return matches;
}
