// src/scanners/secrets/detectors/providerPatterns.ts
// Provider-specific secret detectors (Cloud, VCS, AI, Stripe, Slack, Firebase, Supabase, Auth).

import { Confidence, Severity } from '../../../core/findings/finding';
import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { forEachLineChunk, MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';

interface ProviderPatternSpec {
  ruleId: string;
  regex: RegExp;
  captureGroup?: number;
  confidence: Confidence;
  severityOverride?: Severity;
  titleOverride?: string;
}

const PROVIDER_SPECS: readonly ProviderPatternSpec[] = [
  // Cloud: AWS Access Key ID
  {
    ruleId: 'SEC-SECRET-001',
    regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Cloud: AWS Secret Access Key assignment
  {
    ruleId: 'SEC-SECRET-002',
    regex: /\b(?:aws_secret_access_key|aws_secret_key|AWS_SECRET_ACCESS_KEY|AWS_SECRET_KEY|awsSecretAccessKey|secretAccessKey)\b\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Developer platforms: GitHub tokens (PAT, fine-grained, OAuth, App)
  {
    ruleId: 'SEC-SECRET-003',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Developer platforms: GitLab PAT / deploy / runner / OAuth tokens
  {
    ruleId: 'SEC-SECRET-004',
    regex: /\b((?:glpat|gldt|glrt|gloas)-[A-Za-z0-9_-]{20,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // AI: OpenAI (sk-proj-, sk-svcacct-, sk-admin-, or sk-) — avoid matching sk-or- / sk-ant- / sk_live_
  {
    ruleId: 'SEC-SECRET-005',
    regex: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-(?!or-|ant-)[A-Za-z0-9]{20,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // AI: OpenRouter
  {
    ruleId: 'SEC-SECRET-006',
    regex: /\b(sk-or-(?:v1-)?[A-Za-z0-9_-]{20,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // AI: Anthropic
  {
    ruleId: 'SEC-SECRET-007',
    regex: /\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Payment: Stripe live & test secret/restricted/webhook keys
  {
    ruleId: 'SEC-SECRET-008',
    regex: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}|whsec_[0-9a-zA-Z]{24,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Communication: Slack tokens
  {
    ruleId: 'SEC-SECRET-009',
    regex: /\b(xox[bpoasr]-[0-9]{10,}-[0-9A-Za-z-]{10,}|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+)\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Communication: Slack Webhook URL
  {
    ruleId: 'SEC-SECRET-010',
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{16,})/g,
    captureGroup: 1,
    confidence: 'high',
  },
  // Backend: Google / Firebase API Key
  {
    ruleId: 'SEC-SECRET-011',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    captureGroup: 1,
    confidence: 'medium',
  },
  // Backend: Supabase access token (sbp_ / sb_secret_) or service role key assignment
  {
    ruleId: 'SEC-SECRET-012',
    regex: /\b(sbp_[a-f0-9]{32,}|sb_secret_[A-Za-z0-9_-]{20,})\b/g,
    captureGroup: 1,
    confidence: 'high',
  },
  {
    ruleId: 'SEC-SECRET-012',
    regex: /\b(?:SUPABASE_SERVICE_ROLE_KEY|supabase_service_role_key|serviceRoleKey)\b\s*[:=]\s*['"]?(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})['"]?/g,
    captureGroup: 1,
    confidence: 'high',
    titleOverride: 'Supabase Service-Role Key',
  },
  // Auth: JWT-like tokens
  {
    ruleId: 'SEC-SECRET-014',
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    captureGroup: 1,
    confidence: 'medium',
  },
  // Auth: Bearer token literals
  {
    ruleId: 'SEC-SECRET-015',
    regex: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})\b/g,
    captureGroup: 1,
    confidence: 'medium',
  },
];

function isValidJwtStructure(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [headerB64, payloadB64, signature] = parts;
  if (!headerB64 || !payloadB64 || !signature || signature.length < 10) return false;
  if (/^(?:signature|sig|placeholder|example|dummy|x+|a+)$/i.test(signature)) return false;

  try {
    const headerRaw = Buffer.from(headerB64, 'base64url').toString('utf8');
    const payloadRaw = Buffer.from(payloadB64, 'base64url').toString('utf8');
    const header = JSON.parse(headerRaw) as unknown;
    const payload = JSON.parse(payloadRaw) as unknown;

    if (!header || typeof header !== 'object' || Array.isArray(header)) return false;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;

    const hdrObj = header as Record<string, unknown>;
    return typeof hdrObj.alg === 'string' || typeof hdrObj.typ === 'string';
  } catch {
    return false;
  }
}

export function detectProviderSecrets(
  lines: readonly string[],
  onTruncatedLine?: (lineNumber: number) => void,
  chunkControl?: { abortSignal?: AbortSignal; deadlineAt?: number; onAborted?: () => void }
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const seenIndexByPos = new Map<string, number>();

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    if (!rawLine) continue;

    const { truncated, aborted } = forEachLineChunk(
      rawLine,
      (chunk, offset) => {
        for (const spec of PROVIDER_SPECS) {
          const rule = SECRET_RULE_MAP.get(spec.ruleId);
          if (!rule) continue;

          spec.regex.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = spec.regex.exec(chunk)) !== null) {
            const matchedValue = spec.captureGroup ? m[spec.captureGroup] : m[0];
            if (!matchedValue) continue;
            if (spec.ruleId === 'SEC-SECRET-014' && !isValidJwtStructure(matchedValue)) {
              continue;
            }

            const absCol = offset + m.index;
            const posKey = `${rule.id}:${i + 1}:${absCol}`;
            const existingIdx = seenIndexByPos.get(posKey);
            if (existingIdx !== undefined && matchedValue.length <= matches[existingIdx].matchedValue.length) {
              continue;
            }

            let severity = spec.severityOverride ?? rule.defaultSeverity;
            let confidence = spec.confidence;
            if (spec.ruleId === 'SEC-SECRET-008' && matchedValue.includes('_test_')) {
              severity = 'medium';
              confidence = 'medium';
            }

            const lineText =
              rawLine.length > MAX_LINE_SCAN_LENGTH
                ? chunk
                : rawLine;

            const entry: RawSecretMatch = {
              ruleId: rule.id,
              title: spec.titleOverride ?? rule.name,
              description: rule.description,
              severity,
              baseConfidence: confidence,
              matchedValue,
              startLine: i + 1,
              startColumn: absCol,
              lineText,
              remediation: rule.remediation,
              discriminator: `${rule.id}:${i + 1}:${absCol}`,
            };

            if (existingIdx !== undefined) {
              matches[existingIdx] = entry;
            } else {
              seenIndexByPos.set(posKey, matches.length);
              matches.push(entry);
            }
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
