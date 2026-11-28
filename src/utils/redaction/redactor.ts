// src/utils/redaction/redactor.ts
// Centralized secret redaction to ensure raw credentials never appear
// in findings, terminal output, JSON/SARIF reports, or error logs.

export const REDACTED_MARKER = '[REDACTED]';

const CREDENTIAL_PATTERNS: RegExp[] = [
  // Private key blocks
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  // OpenAI / OpenRouter / Anthropic keys
  /\bsk-(?:or-|proj-|ant-)[a-zA-Z0-9_-]{16,}\b/g,
  /\bsk-[a-zA-Z0-9]{20,}\b/g,
  // GitHub & GitLab tokens
  /\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{20,}\b/g,
  /\bgithub_pat_[a-zA-Z0-9_]{20,}\b/g,
  /\bglpat-[a-zA-Z0-9_-]{20,}\b/g,
  // AWS Access Key ID
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  // Stripe keys
  /\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b/g,
  // Slack tokens & webhooks
  /\bxox[bpoas]-[0-9a-zA-Z-]{10,}\b/g,
  /\bxapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-z0-9]+\b/g,
  /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{16,}/g,
  // Google / Firebase / Supabase
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bsbp_[a-f0-9]{32,}\b/g,
  // Bearer & JWT tokens
  /\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b/g,
  /\beyJ[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\.[A-Za-z0-9-_]{10,}\b/g,
  // Connection strings with embedded credentials: protocol://user:pass@host
  /\b([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^:\s/@]+):([^@\s]+)@/g,
  // Key/password assignment in code or env: PASSWORD="...", apiKey: '...'
  /\b((?:password|passwd|pwd|secret|token|api_?key|private_?key|client_?secret|access_?key|aws_secret_access_key)\s*[:=]\s*['"`]?)([^'"`\r\n\s]{4,})(['"`]?)/gi,
];

/**
 * Redact a raw secret value completely.
 * Never reveals prefix or suffix characters of a secret.
 */
export function redactSecret(value: string | undefined | null): string {
  if (value === undefined || value === null || value === '') {
    return '';
  }
  return REDACTED_MARKER;
}

/**
 * Redact any known secret patterns and optional explicit secret literals
 * from a snippet of evidence or diagnostic text.
 */
export function redactEvidence(
  text: string,
  knownSecrets: readonly string[] = [],
  maxLength = 240
): string {
  if (!text) return '';

  let sanitized = text;

  // Replace explicit known secret values first (longest first to avoid partial overlap)
  const sortedSecrets = [...knownSecrets]
    .filter((s) => s && s.length >= 4)
    .sort((a, b) => b.length - a.length);

  for (const secret of sortedSecrets) {
    if (sanitized.includes(secret)) {
      sanitized = sanitized.split(secret).join(REDACTED_MARKER);
    }
  }

  // Replace regex-matched credential patterns
  for (const pattern of CREDENTIAL_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.source.includes(':\\/\\/')) {
      sanitized = sanitized.replace(pattern, `$1$2:${REDACTED_MARKER}@`);
    } else if (pattern.source.includes('password|passwd')) {
      sanitized = sanitized.replace(pattern, `$1${REDACTED_MARKER}$3`);
    } else {
      sanitized = sanitized.replace(pattern, REDACTED_MARKER);
    }
  }

  // Truncate safely without cutting mid-marker if possible
  if (sanitized.length > maxLength) {
    return sanitized.slice(0, maxLength - 3) + '...';
  }

  return sanitized;
}

/**
 * Sanitize an unknown error into a safe string that never leaks credentials.
 */
export function sanitizeErrorMessage(err: unknown, knownSecrets: readonly string[] = []): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactEvidence(raw, knownSecrets, 500);
}
