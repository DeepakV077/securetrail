// src/scanners/secrets/utils/regexSafety.ts
// Validates custom regular expressions to prevent catastrophic backtracking (ReDoS)
// and enforces bounded line scanning.

import { ConfigError } from '../../../core/errors/scanErrors';

const UNSAFE_NESTED_QUANTIFIER_RE = /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]/;
const MAX_CUSTOM_PATTERN_LENGTH = 512;
export const MAX_LINE_SCAN_LENGTH = 4096;
export const LINE_CHUNK_SIZE = 8192;
export const LINE_CHUNK_OVERLAP = 2048;
export const MAX_CHUNKS_PER_LINE = 1024;

export interface LineChunkOptions {
  chunkSize?: number;
  overlap?: number;
  maxChunks?: number;
  abortSignal?: AbortSignal;
  deadlineAt?: number;
}

export interface LineChunkResult {
  truncated: boolean;
  aborted: boolean;
}

/**
 * Scan a potentially very long line in bounded overlapping chunks so secrets
 * past MAX_LINE_SCAN_LENGTH (including long JWTs, connection strings, and
 * variable-length tokens up to LINE_CHUNK_OVERLAP chars) are detected without
 * ReDoS risk, unbounded memory, or missed boundary-crossing matches.
 */
export function forEachLineChunk(
  line: string,
  visitor: (chunk: string, offset: number) => void,
  options: LineChunkOptions = {}
): LineChunkResult {
  if (!line) return { truncated: false, aborted: false };
  const chunkSize = options.chunkSize ?? LINE_CHUNK_SIZE;
  const overlap = options.overlap ?? LINE_CHUNK_OVERLAP;
  const maxChunks = options.maxChunks ?? MAX_CHUNKS_PER_LINE;
  const { abortSignal, deadlineAt } = options;

  if (abortSignal?.aborted || (deadlineAt !== undefined && Date.now() >= deadlineAt)) {
    return { truncated: true, aborted: true };
  }

  if (line.length <= chunkSize) {
    visitor(line, 0);
    return { truncated: false, aborted: false };
  }

  const step = Math.max(1, chunkSize - overlap);
  let chunkCount = 0;
  for (let offset = 0; offset < line.length; offset += step) {
    if (
      chunkCount > 0 &&
      chunkCount % 16 === 0 &&
      (abortSignal?.aborted || (deadlineAt !== undefined && Date.now() >= deadlineAt))
    ) {
      return { truncated: true, aborted: true };
    }
    if (chunkCount >= maxChunks) {
      return { truncated: true, aborted: false };
    }
    const chunk = line.slice(offset, offset + chunkSize);
    visitor(chunk, offset);
    chunkCount++;
    if (offset + chunkSize >= line.length) {
      break;
    }
  }
  return { truncated: false, aborted: false };
}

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
