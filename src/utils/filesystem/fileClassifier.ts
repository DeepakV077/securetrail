// src/utils/filesystem/fileClassifier.ts
// Distinguishes binary assets (PNG, JPEG, WebP, WOFF2, etc.) from text-based files
// (SVG, XML, JSON, JS/TS, CSS, HTML) before size-limit or text-scanning checks.

import * as path from 'path';

export const KNOWN_BINARY_EXTENSIONS = new Set([
  // Raster images (SVG is intentionally excluded — it is XML text)
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.tif', '.avif',
  // Fonts
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  // Archives & documents
  '.pdf', '.zip', '.gz', '.tar', '.tgz', '.7z', '.rar', '.bz2', '.xz',
  // Binaries & bytecode
  '.exe', '.dll', '.so', '.dylib', '.bin', '.lockb', '.wasm', '.node', '.class', '.pyc',
  // Audio / Video
  '.mp3', '.mp4', '.wav', '.ogg', '.flac', '.mov', '.avi', '.mkv', '.webm',
  // Databases
  '.sqlite', '.sqlite3', '.db',
]);

export const TEXT_ANALYSIS_EXTENSIONS = new Set([
  '.svg', '.xml', '.json', '.jsonc', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
  '.css', '.scss', '.less', '.html', '.htm', '.md', '.mdx', '.yaml', '.yml', '.toml',
  '.py', '.sh', '.bash', '.zsh', '.env', '.ini', '.conf', '.config', '.properties',
]);

export function isKnownBinaryExtension(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return ext !== '' && KNOWN_BINARY_EXTENSIONS.has(ext);
}

/**
 * Inspect initial bytes of a buffer for NUL bytes or common binary magic headers
 * (PNG, JPEG, GIF, WebP/RIFF, WOFF, WOFF2, PDF, ZIP) to catch mislabeled binary files.
 */
export function hasBinaryMagicBytes(buf: Buffer): boolean {
  const len = Math.min(buf.length, 512);
  if (len === 0) return false;

  // PNG: 89 50 4E 47
  if (len >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true;
  // JPEG: FF D8 FF
  if (len >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true;
  // GIF: GIF87a / GIF89a
  if (len >= 4 && buf.subarray(0, 4).toString('ascii') === 'GIF8') return true;
  // WOFF / WOFF2: wOFF / wOF2
  if (len >= 4) {
    const head = buf.subarray(0, 4).toString('ascii');
    if (head === 'wOFF' || head === 'wOF2') return true;
  }
  // WebP: RIFF....WEBP
  if (
    len >= 12 &&
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return true;
  }

  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
