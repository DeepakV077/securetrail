// src/scanners/secrets/detectors/templateLiteralDetector.ts
// Detects credentials, private keys, and connection strings inside multiline
// JavaScript/TypeScript template literals without duplicating single-line matches.

import { SECRET_RULE_MAP } from '../rules/secretRules';
import { RawSecretMatch } from '../types';
import { extractVariableName } from '../utils/contextAnalyzer';
import { detectConnectionStrings } from './connectionStringDetector';
import { detectGenericSecrets } from './genericDetector';
import { detectPrivateKeys } from './privateKeyDetector';
import { detectProviderSecrets } from './providerPatterns';

export const MAX_TEMPLATE_LINES = 64;
export const MAX_TEMPLATE_CHARS = 8192;
export const MAX_TEMPLATES_PER_FILE = 256;

const JS_TS_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
const ASSIGNMENT_KEY_RE =
  /\b([A-Za-z_][A-Za-z0-9_]*(?:secret|password|passwd|pwd|token|api[_-]?key|auth|credential|private[_-]?key)[A-Za-z0-9_]*)\b\s*[:=]\s*`/i;

interface TemplateBlock {
  startLine: number;
  endLine: number;
  startLineText: string;
  body: string;
}

/**
 * Extract multiline backtick template literals with bounded line and char limits.
 * Interpolations `${...}` are neutralized to spaces so literal segments remain isolated.
 */
function extractMultilineTemplates(lines: readonly string[]): TemplateBlock[] {
  const blocks: TemplateBlock[] = [];
  let i = 0;

  while (i < lines.length && blocks.length < MAX_TEMPLATES_PER_FILE) {
    const line = lines[i];
    const openIdx = findUnescapedBacktick(line, 0);
    if (openIdx === -1) {
      i++;
      continue;
    }

    // Check if closed on the same line (single-line template literals are handled by line detectors)
    const sameLineClose = findTemplateCloseOnLine(line, openIdx + 1);
    if (sameLineClose !== -1) {
      i++;
      continue;
    }

    const startLine = i + 1;
    const chunks: string[] = [stripInterpolations(line.slice(openIdx + 1))];
    let totalChars = chunks[0].length;
    let endLine = startLine;
    let closed = false;

    for (let j = i + 1; j < lines.length && j - i < MAX_TEMPLATE_LINES; j++) {
      const nextLine = lines[j];
      const closeIdx = findTemplateCloseOnLine(nextLine, 0);
      if (closeIdx !== -1) {
        chunks.push(stripInterpolations(nextLine.slice(0, closeIdx)));
        endLine = j + 1;
        closed = true;
        i = j + 1;
        break;
      }
      const part = stripInterpolations(nextLine);
      if (totalChars + part.length > MAX_TEMPLATE_CHARS) {
        chunks.push(part.slice(0, Math.max(0, MAX_TEMPLATE_CHARS - totalChars)));
        endLine = j + 1;
        i = j + 1;
        break;
      }
      chunks.push(part);
      totalChars += part.length;
      endLine = j + 1;
    }

    if (!closed && endLine === startLine) {
      i++;
      continue;
    }
    if (!closed) {
      i = endLine;
    }

    if (endLine > startLine) {
      blocks.push({
        startLine,
        endLine,
        startLineText: line,
        body: chunks.join('\n'),
      });
    }
  }

  return blocks;
}

function findUnescapedBacktick(line: string, from: number): number {
  for (let idx = from; idx < line.length; idx++) {
    if (line[idx] === '\\') {
      idx++;
      continue;
    }
    if (line[idx] === '`') return idx;
  }
  return -1;
}

function findTemplateCloseOnLine(line: string, from: number): number {
  let idx = from;
  while (idx < line.length) {
    if (line[idx] === '\\') {
      idx += 2;
      continue;
    }
    if (line[idx] === '$' && line[idx + 1] === '{') {
      // Skip balanced single-line interpolation if present
      let depth = 1;
      idx += 2;
      while (idx < line.length && depth > 0) {
        if (line[idx] === '\\') {
          idx += 2;
          continue;
        }
        if (line[idx] === '{') depth++;
        else if (line[idx] === '}') depth--;
        idx++;
      }
      continue;
    }
    if (line[idx] === '`') return idx;
    idx++;
  }
  return -1;
}

function stripInterpolations(segment: string): string {
  return segment.replace(/\$\{[^}]*\}/g, ' ');
}

export function detectTemplateLiteralSecrets(
  lines: readonly string[],
  fileExt: string
): RawSecretMatch[] {
  if (!JS_TS_EXTENSIONS.has(fileExt.toLowerCase())) return [];

  const blocks = extractMultilineTemplates(lines);
  if (blocks.length === 0) return [];

  const matches: RawSecretMatch[] = [];
  const rule = SECRET_RULE_MAP.get('SEC-SECRET-024')!;
  const seen = new Set<string>();

  for (const block of blocks) {
    const bodyLines = block.body.split('\n');
    const trimmedBody = block.body.trim();
    if (!trimmedBody) continue;

    // 1. Check collapsed single-line form for credentials/URIs wrapped across lines
    const collapsed = bodyLines.map((l) => l.trim()).join('');
    const collapsedMatches = [
      ...detectProviderSecrets([collapsed]),
      ...detectConnectionStrings([collapsed]),
    ];

    // Also run single-line detectors on individual lines to avoid duplicating
    // tokens that are already detected cleanly on a single file line.
    const singleLineValues = new Set<string>();
    for (const l of bodyLines) {
      for (const m of detectProviderSecrets([l])) singleLineValues.add(m.matchedValue);
      for (const m of detectConnectionStrings([l])) singleLineValues.add(m.matchedValue);
    }

    for (const cm of collapsedMatches) {
      if (singleLineValues.has(cm.matchedValue)) continue;
      const dedupKey = `${block.startLine}:${cm.matchedValue}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);

      matches.push({
        ruleId: 'SEC-SECRET-024',
        title: `${rule.name} (${cm.ruleId})`,
        description: `${rule.description} Wrapped credential matched ${cm.ruleId} across lines ${block.startLine}-${block.endLine}.`,
        severity: cm.severity,
        baseConfidence: cm.baseConfidence,
        matchedValue: cm.matchedValue,
        startLine: block.startLine,
        endLine: block.endLine,
        lineText: block.startLineText,
        variableName: extractVariableName(block.startLineText),
        remediation: rule.remediation,
        discriminator: `SEC-SECRET-024:wrapped:${cm.ruleId}:${block.startLine}`,
      });
    }

    // 2. Check multiline private keys if not already emitted by privateKeyDetector
    // (privateKeyDetector already scans lines[], so skip PEM blocks to avoid duplicates).
    const hasPem = detectPrivateKeys(bodyLines).length > 0;
    if (hasPem) continue;

    // 3. Check multiline credential assignment: `const apiSecret = `\n  <value>\n``
    const assignMatch = ASSIGNMENT_KEY_RE.exec(block.startLineText);
    if (assignMatch) {
      const varName = assignMatch[1];
      // Reconstruct a synthetic single-line assignment from non-empty body lines
      const syntheticValue = bodyLines.map((l) => l.trim()).filter(Boolean).join('');
      if (syntheticValue.length >= 8 && syntheticValue.length <= 512) {
        const syntheticLine = `${varName} = "${syntheticValue}"`;
        const genMatches = detectGenericSecrets([syntheticLine], true);
        for (const gm of genMatches) {
          if (singleLineValues.has(gm.matchedValue)) continue;
          const dedupKey = `${block.startLine}:${gm.matchedValue}`;
          if (seen.has(dedupKey)) continue;
          seen.add(dedupKey);

          matches.push({
            ruleId: 'SEC-SECRET-024',
            title: rule.name,
            description: `${rule.description} Multiline assignment to ${varName} across lines ${block.startLine}-${block.endLine}.`,
            severity: gm.severity,
            baseConfidence: gm.baseConfidence,
            matchedValue: gm.matchedValue,
            startLine: block.startLine,
            endLine: block.endLine,
            lineText: block.startLineText,
            variableName: varName,
            remediation: rule.remediation,
            discriminator: `SEC-SECRET-024:assign:${varName}:${block.startLine}`,
          });
        }
      }
    }
  }

  return matches;
}
