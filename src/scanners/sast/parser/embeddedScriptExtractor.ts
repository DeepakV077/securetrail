// src/scanners/sast/parser/embeddedScriptExtractor.ts
// Narrowly scoped embedded <script> / frontmatter extractor for .vue, .svelte, and .astro files.
// Preserves exact 1-based line numbers and 0-based column offsets without evaluating templates.

import * as path from 'path';
import { SastLanguage } from '../types';

export interface ExtractedScriptBlock {
  language: SastLanguage;
  /** Line- and column-aligned code (content outside this block replaced with newlines/spaces). */
  alignedCode: string;
  startLine: number;
}

export interface EmbeddedScriptExtractionResult {
  kind: 'vue' | 'svelte' | 'astro';
  blocks: ExtractedScriptBlock[];
  hasMalformedBlocks: boolean;
  malformedReason?: string;
}

function padPreservingPosition(fullSource: string, startOffset: number, endOffset: number): {
  alignedCode: string;
  startLine: number;
} {
  let line = 1;
  let prefix = '';
  for (let i = 0; i < startOffset; i++) {
    const ch = fullSource[i];
    if (ch === '\n') {
      line++;
      prefix += '\n';
    } else if (ch === '\r') {
      prefix += '\r';
    } else {
      prefix += ' ';
    }
  }
  return {
    alignedCode: prefix + fullSource.slice(startOffset, endOffset),
    startLine: line,
  };
}

function parseScriptLangAttr(attrs: string, defaultLang: SastLanguage): SastLanguage {
  const m = /\blang\s*=\s*(['"])([^'"]+)\1/i.exec(attrs);
  if (!m) return defaultLang;
  const val = m[2].toLowerCase().trim();
  if (val === 'tsx') return 'tsx';
  if (val === 'ts' || val === 'typescript') return 'ts';
  if (val === 'jsx') return 'jsx';
  return 'js';
}

/**
 * Find end of opening `<script ...>` tag while respecting quoted attribute values.
 */
function findTagClose(source: string, openTagStart: number): number {
  let quote: string | null = null;
  for (let i = openTagStart; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
    } else {
      if (ch === '"' || ch === "'") quote = ch;
      else if (ch === '>') return i;
    }
  }
  return -1;
}

/**
 * Extract `<script>` blocks from `.vue`, `.svelte`, or `.astro` (and Astro `---` frontmatter).
 * Skips HTML comments `<!-- ... -->` so commented-out `<script>` tags are not extracted.
 */
export function extractEmbeddedScripts(
  filePath: string,
  source: string
): EmbeddedScriptExtractionResult | null {
  const ext = path.extname(filePath).toLowerCase();
  if (ext !== '.vue' && ext !== '.svelte' && ext !== '.astro') return null;

  const kind = ext.slice(1) as 'vue' | 'svelte' | 'astro';
  const blocks: ExtractedScriptBlock[] = [];
  let hasMalformedBlocks = false;
  let malformedReason: string | undefined;

  let cursor = 0;

  // Astro frontmatter: `--- ... ---` at the start of the file (allowing leading whitespace/BOM)
  if (kind === 'astro') {
    const fmStartMatch = /^[\uFEFF\s]*---(?:\r?\n|$)/.exec(source);
    if (fmStartMatch) {
      const fmBodyStart = fmStartMatch[0].length;
      const closeMatch = /\r?\n---(?:\r?\n|$)/.exec(source.slice(fmBodyStart));
      if (!closeMatch) {
        hasMalformedBlocks = true;
        malformedReason = 'Unclosed Astro frontmatter block';
      } else {
        const fmBodyEnd = fmBodyStart + closeMatch.index;
        if (source.slice(fmBodyStart, fmBodyEnd).trim().length > 0) {
          const padded = padPreservingPosition(source, fmBodyStart, fmBodyEnd);
          blocks.push({
            language: 'ts',
            alignedCode: padded.alignedCode,
            startLine: padded.startLine,
          });
        }
        cursor = fmBodyEnd + closeMatch[0].length;
      }
    }
  }

  // Scan for <script ...>...</script>, skipping <!-- ... --> HTML comments
  while (cursor < source.length) {
    const commentIdx = source.indexOf('<!--', cursor);
    const scriptIdx = source.slice(cursor).search(/<script\b/i);
    const absScriptIdx = scriptIdx === -1 ? -1 : cursor + scriptIdx;

    if (absScriptIdx === -1) break;

    if (commentIdx !== -1 && commentIdx < absScriptIdx) {
      const commentEnd = source.indexOf('-->', commentIdx + 4);
      if (commentEnd === -1) break;
      cursor = commentEnd + 3;
      continue;
    }

    const tagCloseIdx = findTagClose(source, absScriptIdx);
    if (tagCloseIdx === -1) {
      hasMalformedBlocks = true;
      malformedReason = 'Unclosed <script> opening tag';
      break;
    }

    const attrs = source.slice(absScriptIdx + 7, tagCloseIdx);
    // Self-closing <script ... />
    if (attrs.trimEnd().endsWith('/')) {
      cursor = tagCloseIdx + 1;
      continue;
    }

    const bodyStart = tagCloseIdx + 1;
    const closeMatch = /<\/script\s*>/i.exec(source.slice(bodyStart));
    if (!closeMatch) {
      hasMalformedBlocks = true;
      malformedReason = 'Unclosed <script> block';
      break;
    }

    const bodyEnd = bodyStart + closeMatch.index;
    const body = source.slice(bodyStart, bodyEnd);
    if (body.trim().length > 0) {
      const defaultLang: SastLanguage = kind === 'astro' ? 'ts' : 'js';
      const language = parseScriptLangAttr(attrs, defaultLang);
      const padded = padPreservingPosition(source, bodyStart, bodyEnd);
      blocks.push({
        language,
        alignedCode: padded.alignedCode,
        startLine: padded.startLine,
      });
    }

    cursor = bodyEnd + closeMatch[0].length;
  }

  return {
    kind,
    blocks,
    hasMalformedBlocks,
    malformedReason,
  };
}
