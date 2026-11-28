// src/risk/utils/deterministicId.ts
// Deterministic SHA-256 identifiers for correlations, attack chains, and remediation plans.

import * as crypto from 'crypto';

export function buildDeterministicId(prefix: string, parts: readonly string[]): string {
  const payload = parts.join('|');
  const digest = crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
  return `${prefix}_${digest.slice(0, 12)}`;
}
