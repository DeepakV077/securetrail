// src/scanners/secrets/detectors/encodedSecretDetector.ts
// Bounded single-pass Base64, base64url, and Hex credential decoder.
// Never performs recursive decoding and validates printable UTF-8 output
// before running structured secret detectors to prevent binary/data false positives.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { extractVariableName } from '../utils/contextAnalyzer';
import { forEachLineChunk, MAX_LINE_SCAN_LENGTH } from '../utils/regexSafety';
import { detectConnectionStrings } from './connectionStringDetector';
import { detectGenericSecrets } from './genericDetector';
import { detectPrivateKeys } from './privateKeyDetector';
import { detectProviderSecrets } from './providerPatterns';

export const MAX_ENCODED_TOKEN_LENGTH = 2048;
export const MAX_DECODED_BYTES = 1536;
export const MAX_ENCODED_CANDIDATES_PER_LINE = 16;
export const MAX_ENCODED_CANDIDATES_PER_FILE = 256;

const MIN_BASE64_LENGTH = 20;
const MIN_HEX_LENGTH = 32;

// Explicit decode calls: Buffer.from('...', 'base64'|'base64url'|'hex') or atob('...')
const EXPLICIT_DECODE_RE =
  /\b(?:Buffer\.from\(\s*['"`]([A-Za-z0-9+/=_-]{20,2048})['"`]\s*,\s*['"`](base64|base64url|hex)['"`]|atob\(\s*['"`]([A-Za-z0-9+/=_-]{20,2048})['"`]\s*\))/g;

// Quoted or .env-assigned encoded literals
const QUOTED_TOKEN_RE = /['"`]([A-Za-z0-9+/=_-]{20,2048})['"`]/g;
const HEX_TOKEN_RE = /\b(?:0x)?([0-9a-fA-F]{32,2048})\b/g;

type EncodingKind = 'base64' | 'hex';

interface EncodedCandidate {
  token: string;
  encoding: EncodingKind;
  col: number;
  explicit: boolean;
}

function isPrintableUtf8Text(buf: Buffer): string | null {
  if (buf.length < 8 || buf.length > MAX_DECODED_BYTES) return null;
  // Reject NUL bytes immediately
  if (buf.includes(0)) return null;

  const text = buf.toString('utf8');
  if (!text || text.includes('\uFFFD')) return null;

  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      code === 9 || // \t
      code === 10 || // \n
      code === 13 || // \r
      (code >= 32 && code <= 126) ||
      code >= 160
    ) {
      printable++;
    }
  }
  if (printable / text.length < 0.92) return null;
  return text;
}

function decodeBase64Bounded(raw: string): string | null {
  if (raw.length < MIN_BASE64_LENGTH || raw.length > MAX_ENCODED_TOKEN_LENGTH) return null;
  if (raw.length % 4 === 1) return null;
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(raw)) return null;

  const isUrlSafe = raw.includes('-') || raw.includes('_');
  const standard = isUrlSafe ? raw.replace(/-/g, '+').replace(/_/g, '/') : raw;
  const padLen = (4 - (standard.length % 4)) % 4;
  const padded = padLen > 0 && !standard.endsWith('=') ? standard + '='.repeat(padLen) : standard;

  try {
    const buf = Buffer.from(padded, 'base64');
    if (buf.length === 0 || buf.length > MAX_DECODED_BYTES) return null;
    // Ensure input wasn't mostly non-base64 garbage ignored by Buffer.from
    const expectedMinBytes = Math.floor((raw.replace(/=+$/, '').length * 3) / 4);
    if (buf.length < Math.max(8, expectedMinBytes - 1)) return null;
    return isPrintableUtf8Text(buf);
  } catch {
    return null;
  }
}

function decodeHexBounded(raw: string): string | null {
  const clean = raw.startsWith('0x') || raw.startsWith('0X') ? raw.slice(2) : raw;
  if (clean.length < MIN_HEX_LENGTH || clean.length > MAX_ENCODED_TOKEN_LENGTH) return null;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null;

  try {
    const buf = Buffer.from(clean, 'hex');
    return isPrintableUtf8Text(buf);
  } catch {
    return null;
  }
}

function scanDecodedLines(decodedText: string): RawSecretMatch[] {
  const decodedLines = decodedText.split(/\r\n|\r|\n/).slice(0, 64);
  // Single-pass structured detectors only — intentionally omit entropyDetector
  // to avoid false positives on generic encoded text.
  return [
    ...detectProviderSecrets(decodedLines),
    ...detectPrivateKeys(decodedLines),
    ...detectConnectionStrings(decodedLines),
    ...detectGenericSecrets(decodedLines, true),
  ];
}

export function detectEncodedSecrets(
  lines: readonly string[],
  onTruncatedLine?: (lineNumber: number) => void,
  chunkControl?: { abortSignal?: AbortSignal; deadlineAt?: number; onAborted?: () => void }
): RawSecretMatch[] {
  const matches: RawSecretMatch[] = [];
  const seenByPos = new Map<string, number>();
  let totalCandidatesScanned = 0;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    if (totalCandidatesScanned >= MAX_ENCODED_CANDIDATES_PER_FILE) break;
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    const chunkResult = forEachLineChunk(
      line,
      (chunk, chunkOffset) => {
        if (totalCandidatesScanned >= MAX_ENCODED_CANDIDATES_PER_FILE) return;
        const candidates: EncodedCandidate[] = [];
        const seenTokensInChunk = new Set<string>();

        // 1. Explicit Buffer.from / atob calls
        EXPLICIT_DECODE_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = EXPLICIT_DECODE_RE.exec(chunk)) !== null) {
          if (candidates.length >= MAX_ENCODED_CANDIDATES_PER_LINE) break;
          const token = m[1] || m[3];
          const encRaw = (m[2] || 'base64').toLowerCase();
          const encoding: EncodingKind = encRaw === 'hex' ? 'hex' : 'base64';
          if (!token || seenTokensInChunk.has(token)) continue;
          seenTokensInChunk.add(token);
          candidates.push({
            token,
            encoding,
            col: chunkOffset + m.index + 1,
            explicit: true,
          });
        }

        // 2. Quoted tokens (Base64 / Hex)
        QUOTED_TOKEN_RE.lastIndex = 0;
        while ((m = QUOTED_TOKEN_RE.exec(chunk)) !== null) {
          if (candidates.length >= MAX_ENCODED_CANDIDATES_PER_LINE) break;
          const token = m[1];
          if (!token || seenTokensInChunk.has(token)) continue;
          // Skip JWT segments (handled by SEC-SECRET-014)
          if (chunk.includes(`${token}.`) || chunk.includes(`.${token}`)) continue;

          if (/^[0-9a-fA-F]{32,2048}$/.test(token)) {
            seenTokensInChunk.add(token);
            candidates.push({
              token,
              encoding: 'hex',
              col: chunkOffset + m.index + 2,
              explicit: false,
            });
          } else {
            seenTokensInChunk.add(token);
            candidates.push({
              token,
              encoding: 'base64',
              col: chunkOffset + m.index + 2,
              explicit: false,
            });
          }
        }

        // 3. Unquoted hex literals (e.g. 0x... or ENV_VAR=hex)
        HEX_TOKEN_RE.lastIndex = 0;
        while ((m = HEX_TOKEN_RE.exec(chunk)) !== null) {
          if (candidates.length >= MAX_ENCODED_CANDIDATES_PER_LINE) break;
          const token = m[1];
          if (!token || seenTokensInChunk.has(token)) continue;
          seenTokensInChunk.add(token);
          candidates.push({
            token,
            encoding: 'hex',
            col: chunkOffset + m.index + 1,
            explicit: false,
          });
        }

        for (const cand of candidates) {
          if (totalCandidatesScanned >= MAX_ENCODED_CANDIDATES_PER_FILE) break;
          totalCandidatesScanned++;

          const decoded =
            cand.encoding === 'hex'
              ? decodeHexBounded(cand.token)
              : decodeBase64Bounded(cand.token);
          if (!decoded) continue;

          const innerMatches = scanDecodedLines(decoded);
          if (innerMatches.length === 0) continue;

          // Pick highest-priority inner match (provider/private key/conn string first)
          const bestInner = innerMatches[0];
          const ruleId = cand.encoding === 'hex' ? 'SEC-SECRET-023' : 'SEC-SECRET-022';
          const rule = SECRET_RULE_MAP.get(ruleId)!;
          const posKey = `${ruleId}:${lineNum}:${cand.col}`;
          if (seenByPos.has(posKey)) continue;

          const variableName = extractVariableName(line);
          const matchObj: RawSecretMatch = {
            ruleId,
            title: `${rule.name} (${bestInner.ruleId})`,
            description: `${rule.description} Decoded payload matched ${bestInner.ruleId} (${bestInner.title}).`,
            severity: bestInner.severity,
            baseConfidence: cand.explicit || bestInner.baseConfidence === 'high' ? 'high' : 'medium',
            matchedValue: cand.token,
            additionalRedactValues: innerMatches.map((im) => im.matchedValue),
            startLine: lineNum,
            startColumn: cand.col,
            endColumn: cand.col + cand.token.length,
            lineText: line,
            variableName,
            remediation: rule.remediation,
            discriminator: `${ruleId}:${cand.encoding}:${bestInner.ruleId}:${cand.col}`,
          };

          seenByPos.set(posKey, matches.length);
          matches.push(matchObj);
        }
      },
      chunkControl
    );

    if (chunkResult.aborted) break;
    if (chunkResult.truncated && onTruncatedLine) {
      onTruncatedLine(lineNum);
    } else if (line.length > MAX_LINE_SCAN_LENGTH && !chunkResult.truncated) {
      // already handled cleanly within bounded chunks
    }
  }

  return matches;
}
