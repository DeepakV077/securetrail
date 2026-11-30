// src/utils/filesystem/fileClassifier.ts
// Distinguishes binary assets (PNG, JPEG, WebP, WOFF2, etc.) from text-based files
// (SVG, XML, JSON, JS/TS, CSS, HTML) before size-limit or text-scanning checks.

import { isUtf8 } from 'node:buffer';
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
  '.vue', '.svelte', '.astro',
]);

export const SOURCE_CODE_EXTENSIONS = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
  '.py', '.rb', '.go', '.java', '.php', '.rs', '.cs', '.kt', '.kts', '.scala', '.swift',
  '.c', '.cc', '.cpp', '.h', '.hpp',
  '.vue', '.svelte', '.astro',
]);

export function isKnownBinaryExtension(filePath: string): boolean {
  const ext = path.extname(filePath).toLowerCase();
  return ext !== '' && KNOWN_BINARY_EXTENSIONS.has(ext);
}

const GENERATED_ARTIFACT_RE =
  /(?:\.min\.(?:js|mjs|cjs|css)|\.bundle\.(?:js|mjs|cjs)|\.chunk\.(?:js|mjs|cjs|css)|\.map|\.tsbuildinfo)$/i;

/**
 * Identify compiled, minified, chunked, sourcemap, or TS incremental build artifacts
 * independently of framework directory names.
 */
export function isGeneratedArtifactFile(filePath: string): { isGenerated: boolean; reason?: string } {
  const base = path.basename(filePath);
  if (GENERATED_ARTIFACT_RE.test(base)) {
    const extMatch = base.match(GENERATED_ARTIFACT_RE)?.[0]?.toLowerCase() ?? 'generated';
    return { isGenerated: true, reason: `generated/bundled artifact (${extMatch})` };
  }
  return { isGenerated: false };
}

/**
 * Inspect initial bytes of a buffer for NUL bytes or common binary magic headers
 * (PNG, JPEG, GIF, WebP/RIFF, WOFF, WOFF2, PDF, ZIP) to catch mislabeled binary files.
 * UTF-16 LE/BE BOM-prefixed text files legitimately contain NUL bytes and are not flagged here.
 */
export function hasBinaryMagicBytes(buf: Buffer): boolean {
  const len = Math.min(buf.length, 8192);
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
  // PDF: %PDF-
  if (len >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') return true;
  // ZIP: PK\x03\x04
  if (len >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) return true;

  // UTF-16 LE / BE BOM-prefixed files legitimately contain NUL bytes in ASCII characters.
  if (len >= 2) {
    if ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff)) {
      return false;
    }
  }

  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export type TextEncoding = 'utf-8' | 'utf-8-bom' | 'utf-16le' | 'utf-16be';

export interface DecodeTextResult {
  ok: boolean;
  content?: string;
  encoding?: TextEncoding;
  isBinary?: boolean;
  errorCode?: 'BINARY_CONTENT' | 'UNSUPPORTED_ENCODING';
  message?: string;
}

function decodeUtf8(payload: Buffer, encoding: 'utf-8' | 'utf-8-bom'): DecodeTextResult {
  if (!isUtf8(payload)) {
    return {
      ok: false,
      errorCode: 'UNSUPPORTED_ENCODING',
      message: 'Invalid UTF-8 byte sequence',
    };
  }
  return { ok: true, content: payload.toString('utf-8'), encoding };
}

/**
 * Decode a raw file buffer into text while handling UTF-8, UTF-8 BOM, UTF-16 LE BOM,
 * and UTF-16 BE BOM. Rejects true binary files (magic headers or NUL bytes) and
 * malformed/truncated UTF-16 byte streams with explicit diagnostics.
 */
export function decodeTextBuffer(buf: Buffer): DecodeTextResult {
  if (buf.length === 0) {
    return { ok: true, content: '', encoding: 'utf-8' };
  }

  // UTF-8 BOM: EF BB BF
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    const payload = buf.subarray(3);
    if (hasBinaryMagicBytes(payload) || payload.subarray(0, 8192).includes(0)) {
      return {
        ok: false,
        isBinary: true,
        errorCode: 'BINARY_CONTENT',
        message: 'Binary NUL bytes detected in file',
      };
    }
    return decodeUtf8(payload, 'utf-8-bom');
  }

  // UTF-16 LE BOM: FF FE
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    const payload = buf.subarray(2);
    if (payload.length % 2 !== 0) {
      return {
        ok: false,
        errorCode: 'UNSUPPORTED_ENCODING',
        message: 'Truncated UTF-16 LE byte stream (odd byte length)',
      };
    }
    return { ok: true, content: payload.toString('utf16le'), encoding: 'utf-16le' };
  }

  // UTF-16 BE BOM: FE FF
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const payload = buf.subarray(2);
    if (payload.length % 2 !== 0) {
      return {
        ok: false,
        errorCode: 'UNSUPPORTED_ENCODING',
        message: 'Truncated UTF-16 BE byte stream (odd byte length)',
      };
    }
    const swapped = Buffer.allocUnsafe(payload.length);
    for (let i = 0; i < payload.length; i += 2) {
      swapped[i] = payload[i + 1];
      swapped[i + 1] = payload[i];
    }
    return { ok: true, content: swapped.toString('utf16le'), encoding: 'utf-16be' };
  }

  if (hasBinaryMagicBytes(buf) || buf.subarray(0, 8192).includes(0)) {
    return {
      ok: false,
      isBinary: true,
      errorCode: 'BINARY_CONTENT',
      message: 'Binary content detected',
    };
  }

  return decodeUtf8(buf, 'utf-8');
}
