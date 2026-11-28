// src/core/config/configRedactor.ts
// Recursively redacts sensitive configuration fields without mutating the original object.

import { REDACTED_MARKER, redactEvidence } from '../../utils/redaction/redactor';

const SENSITIVE_KEY_RE =
  /(?:secret|token|password|passwd|pwd|api_?key|private_?key|credential|auth_?key|allowlist|sensitivevarnames)/i;

function cloneAndRedact(
  value: unknown,
  seen: WeakSet<object>,
  parentKeySensitive = false
): unknown {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    if (parentKeySensitive) return REDACTED_MARKER;
    return redactEvidence(value, [], 500);
  }

  if (typeof value !== 'object') {
    return value;
  }

  if (seen.has(value as object)) {
    return '[Circular]';
  }
  seen.add(value as object);

  if (Array.isArray(value)) {
    return value.map((item) => cloneAndRedact(item, seen, parentKeySensitive));
  }

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    const rawVal = (value as Record<string, unknown>)[key];
    if (rawVal === undefined) continue;
    const keyIsSensitive = parentKeySensitive || SENSITIVE_KEY_RE.test(key);
    out[key] = cloneAndRedact(rawVal, seen, keyIsSensitive);
  }
  return out;
}

/**
 * Return a deep-cloned, redacted copy of a configuration object.
 * Never mutates the original configuration.
 */
export function redactConfigObject<T>(config: T): T {
  return cloneAndRedact(config, new WeakSet<object>(), false) as T;
}
