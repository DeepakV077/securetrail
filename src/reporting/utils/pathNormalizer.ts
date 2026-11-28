// src/reporting/utils/pathNormalizer.ts
// Consistent cross-platform relative POSIX path normalization and SARIF URI encoding.

import * as path from 'path';

/**
 * Normalize a file path into a safe, relative POSIX path (forward slashes)
 * without exposing host-specific absolute directories when avoidable.
 */
export function normalizeReportPath(projectRoot: string, rawPath: string): string {
  if (!rawPath || !rawPath.trim()) {
    return '.';
  }

  const trimmed = rawPath.trim();
  const rootTrimmed = (projectRoot || '.').trim();
  const isPosixRoot = rootTrimmed.startsWith('/') && !/^[A-Za-z]:/.test(rootTrimmed);
  const absRoot = isPosixRoot
    ? path.posix.resolve(rootTrimmed)
    : path.resolve(rootTrimmed).replace(/\\/g, '/');

  let rel: string;
  if (path.isAbsolute(trimmed) || /^[A-Za-z]:[\\/]/.test(trimmed)) {
    const normalizedTarget =
      trimmed.startsWith('/') && !/^[A-Za-z]:/.test(trimmed)
        ? path.posix.resolve(trimmed)
        : trimmed.replace(/\\/g, '/');
    rel = path.posix.relative(absRoot, normalizedTarget);
    if (!rel) rel = path.posix.basename(normalizedTarget) || '.';
  } else {
    rel = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  }

  // Handle paths outside project root safely without leaking full host tree
  if (rel.startsWith('../') || rel === '..' || /^[A-Za-z]:\//.test(rel) || rel.startsWith('/')) {
    const base = path.posix.basename(trimmed.replace(/\\/g, '/'));
    return base ? `<external>/${base}` : '<external>';
  }

  return rel || '.';
}

/**
 * Convert a normalized relative POSIX path into a valid RFC-3986 URI path segment for SARIF.
 */
export function toSarifUri(relPosixPath: string): string {
  return relPosixPath
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');
}
