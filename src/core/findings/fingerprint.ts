// src/core/findings/fingerprint.ts
// Deterministic, cross-platform finding fingerprinting.

import * as crypto from 'crypto';
import * as path from 'path';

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

  const rel = path.relative(absRoot, absFile) || path.basename(absFile);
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
