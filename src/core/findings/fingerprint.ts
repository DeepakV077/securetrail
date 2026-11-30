// src/core/findings/fingerprint.ts
// Deterministic, cross-platform finding fingerprinting.

import * as crypto from 'crypto';
import * as path from 'path';
import { isPathWithinRoot, resolveCanonicalPath } from '../../utils/filesystem/safeFs';

export interface FingerprintInput {
  ruleId: string;
  scanner: string;
  file: string;
  startLine: number;
  discriminator?: string;
}

/**
 * Normalize a file path to POSIX forward-slash format relative to projectRoot
 * so fingerprints remain identical across Windows, macOS, and Linux.
 */
export function normalizeRelativePath(projectRoot: string, filePath: string): string {
  const absRoot = path.resolve(projectRoot);
  const absFile = path.isAbsolute(filePath)
    ? path.resolve(filePath)
    : path.resolve(absRoot, filePath);

  if (isPathWithinRoot(absRoot, absFile)) {
    const rel = path.relative(absRoot, absFile) || path.basename(absFile);
    return rel.replace(/\\/g, '/');
  }

  // Handle root/file pairs where one side is canonicalized (e.g. macOS /var -> /private/var
  // or Windows 8.3 short vs long paths from walkFilesSafe).
  const canonRoot = resolveCanonicalPath(absRoot);
  if (isPathWithinRoot(canonRoot, absFile)) {
    const rel = path.relative(canonRoot, absFile) || path.basename(absFile);
    return rel.replace(/\\/g, '/');
  }

  const canonFile = resolveCanonicalPath(absFile);
  const effectiveRoot = isPathWithinRoot(canonRoot, canonFile) ? canonRoot : absRoot;
  const effectiveFile = isPathWithinRoot(canonRoot, canonFile) ? canonFile : absFile;
  const rel = path.relative(effectiveRoot, effectiveFile) || path.basename(effectiveFile);
  return rel.replace(/\\/g, '/');
}

/**
 * Compute a deterministic SHA-256 fingerprint for a finding.
 * Never includes raw secret values.
 */
export function computeFingerprint(input: FingerprintInput): string {
  const normalizedFile = input.file.replace(/\\/g, '/');
  const payload = [
    input.scanner,
    input.ruleId,
    normalizedFile,
    String(Math.max(1, input.startLine)),
    input.discriminator ?? '',
  ].join('|');

  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Derive a short, stable finding ID from its SHA-256 fingerprint.
 */
export function findingIdFromFingerprint(fingerprint: string): string {
  return `st_${fingerprint.slice(0, 12)}`;
}
