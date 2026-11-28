// src/scanners/secrets/utils/regexSafety.ts
// Validates custom regular expressions to prevent catastrophic backtracking (ReDoS)
// and enforces bounded line scanning.

import { ConfigError } from '../../../core/errors/scanErrors';

const UNSAFE_NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/;
const MAX_CUSTOM_PATTERN_LENGTH = 512;
export const MAX_LINE_SCAN_LENGTH = 4096;

/**
 * Compile a user-provided regex pattern safely, rejecting overly long patterns
 * or obvious nested-quantifier ReDoS constructs.
 */
export function compileSafeCustomRegex(pattern: string, flags = 'g'): RegExp {
  if (!pattern || pattern.length > MAX_CUSTOM_PATTERN_LENGTH) {
    throw new ConfigError(
      `Custom secret pattern must be between 1 and ${MAX_CUSTOM_PATTERN_LENGTH} characters`
    );
  }

  if (UNSAFE_NESTED_QUANTIFIER_RE.test(pattern)) {
    throw new ConfigError(
      `Custom secret pattern rejected due to nested quantifiers (ReDoS risk): ${pattern}`
    );
  }

  const normalizedFlags = flags.includes('g') ? flags : `${flags}g`;
  try {
    return new RegExp(pattern, normalizedFlags);
  } catch (err) {
    throw new ConfigError(`Invalid custom secret regex "${pattern}": ${(err as Error).message}`);
  }
}
