// src/scanners/secrets/utils/regexSafety.ts
// Structurally validates custom regular expressions to prevent catastrophic
// backtracking (ReDoS) and enforces bounded line-chunk scanning.
//
// Note on execution isolation: JavaScript RegExp.prototype.exec() executes
// synchronously on the main thread; Promise.race and AbortSignal cannot preempt
// an active exec() call mid-evaluation. Safety relies on structural pre-validation,
// bounded chunk sizes (LINE_CHUNK_SIZE), and bounded match iterations.

import { ConfigError } from '../../../core/errors/scanErrors';

export const MAX_CUSTOM_PATTERN_LENGTH = 512;
export const MAX_CUSTOM_NESTING_DEPTH = 6;
export const MAX_CUSTOM_QUANTIFIER_BOUND = 256;
export const MAX_CUSTOM_MATCHES_PER_CHUNK = 256;
export const ALLOWED_CUSTOM_REGEX_FLAGS = new Set(['g', 'i', 'm', 's', 'u']);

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

type CharSummary =
  | { kind: 'any' }
  | { kind: 'word' }
  | { kind: 'digit' }
  | { kind: 'space' }
  | { kind: 'literal'; ch: string }
  | { kind: 'class'; negated: boolean; chars: Set<string>; hasRange: boolean }
  | { kind: 'complex' };

interface ParsedAtom {
  summary: CharSummary;
  containsVariableQuantifier: boolean;
  canMatchEmpty: boolean;
  isUnboundedOrRepeating: boolean;
}

function charSummariesMayOverlap(a: CharSummary, b: CharSummary): boolean {
  if (a.kind === 'complex' || b.kind === 'complex') return true;
  if (a.kind === 'any' || b.kind === 'any') return true;
  if (a.kind === 'literal' && b.kind === 'literal') return a.ch === b.ch;
  if (a.kind === 'digit' && b.kind === 'digit') return true;
  if (a.kind === 'word' && b.kind === 'word') return true;
  if (a.kind === 'space' && b.kind === 'space') return true;
  if ((a.kind === 'word' && b.kind === 'digit') || (a.kind === 'digit' && b.kind === 'word')) {
    return true;
  }
  if ((a.kind === 'word' && b.kind === 'space') || (a.kind === 'space' && b.kind === 'word')) {
    return false;
  }
  if ((a.kind === 'digit' && b.kind === 'space') || (a.kind === 'space' && b.kind === 'digit')) {
    return false;
  }

  const matchesChar = (s: CharSummary, ch: string): boolean => {
    switch (s.kind) {
      case 'literal': return s.ch === ch;
      case 'digit': return /[0-9]/.test(ch);
      case 'word': return /[A-Za-z0-9_]/.test(ch);
      case 'space': return /\s/.test(ch);
      case 'class':
        if (s.negated || s.hasRange) return true;
        return s.chars.has(ch);
      default: return true;
    }
  };

  if (a.kind === 'literal') return matchesChar(b, a.ch);
  if (b.kind === 'literal') return matchesChar(a, b.ch);
  if (a.kind === 'class' && b.kind === 'class') {
    if (a.negated || b.negated || a.hasRange || b.hasRange) return true;
    for (const ch of a.chars) {
      if (b.chars.has(ch)) return true;
    }
    return false;
  }
  return true;
}

class RegexStructuralValidator {
  private pos = 0;

  constructor(private readonly pattern: string) {}

  validate(): void {
    this.parseAlternation(0);
    if (this.pos !== this.pattern.length) {
      throw new ConfigError('Custom secret pattern contains an unmatched closing parenthesis.');
    }
  }

  private parseAlternation(depth: number): {
    containsVariableQuantifier: boolean;
    canMatchEmpty: boolean;
    branchSummaries: CharSummary[];
    hasAlternation: boolean;
  } {
    let containsVariableQuantifier = false;
    let canMatchEmpty = false;
    let hasAlternation = false;
    const branchSummaries: CharSummary[] = [];

    while (true) {
      const branch = this.parseSequence(depth);
      if (branch.containsVariableQuantifier) containsVariableQuantifier = true;
      if (branch.canMatchEmpty) canMatchEmpty = true;
      branchSummaries.push(branch.firstSummary);

      if (this.pos < this.pattern.length && this.pattern[this.pos] === '|') {
        hasAlternation = true;
        this.pos++;
        continue;
      }
      break;
    }

    return { containsVariableQuantifier, canMatchEmpty, branchSummaries, hasAlternation };
  }

  private parseSequence(depth: number): {
    containsVariableQuantifier: boolean;
    canMatchEmpty: boolean;
    firstSummary: CharSummary;
  } {
    let containsVariableQuantifier = false;
    let allEmpty = true;
    let firstSummary: CharSummary = { kind: 'complex' };
    let capturedFirst = false;
    let prevAtom: ParsedAtom | null = null;

    while (this.pos < this.pattern.length) {
      const ch = this.pattern[this.pos];
      if (ch === ')' || ch === '|') break;

      if (ch === '*' || ch === '+' || ch === '?') {
        throw new ConfigError('Custom secret pattern has a quantifier without a preceding atom.');
      }

      const atom = this.parseAtom(depth);
      const quant = this.parseOptionalQuantifier();

      if (atom.containsVariableQuantifier) {
        containsVariableQuantifier = true;
      }
      if (quant.isVariable) {
        if (atom.containsVariableQuantifier) {
          throw new ConfigError(
            'Custom secret pattern rejected: nested variable quantifiers are disallowed (ReDoS risk).'
          );
        }
        containsVariableQuantifier = true;
      }

      const isRepeating = quant.isRepeating;
      const canAtomBeEmpty = atom.canMatchEmpty || quant.min === 0;
      if (!canAtomBeEmpty) {
        allEmpty = false;
      }
      if (!capturedFirst) {
        firstSummary = atom.summary;
        capturedFirst = true;
      }

      // Reject adjacent unbounded/variable-repeating atoms whose character sets can overlap (e.g., .*.*, a+a+)
      if (
        prevAtom &&
        prevAtom.isUnboundedOrRepeating &&
        isRepeating &&
        charSummariesMayOverlap(prevAtom.summary, atom.summary)
      ) {
        throw new ConfigError(
          'Custom secret pattern rejected: adjacent overlapping quantified expressions are disallowed (ReDoS risk).'
        );
      }

      prevAtom = {
        summary: atom.summary,
        containsVariableQuantifier: atom.containsVariableQuantifier || quant.isVariable,
        canMatchEmpty: canAtomBeEmpty,
        isUnboundedOrRepeating: isRepeating,
      };
    }

    return {
      containsVariableQuantifier,
      canMatchEmpty: allEmpty,
      firstSummary: capturedFirst ? firstSummary : { kind: 'complex' },
    };
  }

  private parseAtom(depth: number): {
    summary: CharSummary;
    containsVariableQuantifier: boolean;
    canMatchEmpty: boolean;
  } {
    const ch = this.pattern[this.pos];

    if (ch === '(') {
      return this.parseGroup(depth);
    }
    if (ch === '[') {
      return {
        summary: this.parseCharClass(),
        containsVariableQuantifier: false,
        canMatchEmpty: false,
      };
    }
    if (ch === '\\') {
      return {
        summary: this.parseEscape(),
        containsVariableQuantifier: false,
        canMatchEmpty: false,
      };
    }
    if (ch === '.') {
      this.pos++;
      return { summary: { kind: 'any' }, containsVariableQuantifier: false, canMatchEmpty: false };
    }
    if (ch === '^' || ch === '$') {
      this.pos++;
      return { summary: { kind: 'complex' }, containsVariableQuantifier: false, canMatchEmpty: true };
    }

    this.pos++;
    return {
      summary: { kind: 'literal', ch },
      containsVariableQuantifier: false,
      canMatchEmpty: false,
    };
  }

  private parseGroup(depth: number): {
    summary: CharSummary;
    containsVariableQuantifier: boolean;
    canMatchEmpty: boolean;
  } {
    if (depth >= MAX_CUSTOM_NESTING_DEPTH) {
      throw new ConfigError(
        `Custom secret pattern rejected: group nesting exceeds maximum depth of ${MAX_CUSTOM_NESTING_DEPTH}.`
      );
    }
    this.pos++; // consume '('

    if (this.pos < this.pattern.length && this.pattern[this.pos] === '?') {
      this.pos++; // consume '?'
      if (this.pos >= this.pattern.length) {
        throw new ConfigError('Custom secret pattern has an incomplete group modifier.');
      }
      const mod = this.pattern[this.pos];
      if (mod === '=' || mod === '!') {
        throw new ConfigError('Custom secret pattern rejected: lookahead constructs are not supported.');
      }
      if (mod === '<') {
        const next = this.pattern[this.pos + 1];
        if (next === '=' || next === '!') {
          throw new ConfigError('Custom secret pattern rejected: lookbehind constructs are not supported.');
        }
        // Named capturing group (?<name>...)
        this.pos++; // consume '<'
        const nameStart = this.pos;
        while (this.pos < this.pattern.length && this.pattern[this.pos] !== '>') {
          this.pos++;
        }
        if (this.pos >= this.pattern.length || this.pos === nameStart) {
          throw new ConfigError('Custom secret pattern has an invalid named capturing group.');
        }
        this.pos++; // consume '>'
      } else if (mod === ':') {
        this.pos++; // consume ':'
      } else {
        throw new ConfigError('Custom secret pattern rejected: unsupported group modifier.');
      }
    }

    const inner = this.parseAlternation(depth + 1);
    if (this.pos >= this.pattern.length || this.pattern[this.pos] !== ')') {
      throw new ConfigError('Custom secret pattern has an unclosed group.');
    }
    this.pos++; // consume ')'

    // Check if this group is immediately quantified; if it has alternation, validate branches are unambiguous
    const nextCh = this.pattern[this.pos];
    const willBeQuantified = nextCh === '*' || nextCh === '+' || nextCh === '?' || nextCh === '{';
    if (willBeQuantified && inner.hasAlternation) {
      if (inner.canMatchEmpty) {
        throw new ConfigError(
          'Custom secret pattern rejected: quantified alternation with empty-matchable branch (ReDoS risk).'
        );
      }
      for (let i = 0; i < inner.branchSummaries.length; i++) {
        for (let j = i + 1; j < inner.branchSummaries.length; j++) {
          if (charSummariesMayOverlap(inner.branchSummaries[i], inner.branchSummaries[j])) {
            throw new ConfigError(
              'Custom secret pattern rejected: quantified alternation with overlapping branches (ReDoS risk).'
            );
          }
        }
      }
    }

    const summary: CharSummary =
      !inner.hasAlternation && inner.branchSummaries.length === 1
        ? inner.branchSummaries[0]
        : { kind: 'complex' };

    return {
      summary,
      containsVariableQuantifier: inner.containsVariableQuantifier,
      canMatchEmpty: inner.canMatchEmpty,
    };
  }

  private parseCharClass(): CharSummary {
    this.pos++; // consume '['
    let negated = false;
    if (this.pos < this.pattern.length && this.pattern[this.pos] === '^') {
      negated = true;
      this.pos++;
    }

    const chars = new Set<string>();
    let hasRange = false;
    let first = true;

    while (this.pos < this.pattern.length) {
      const ch = this.pattern[this.pos];
      if (ch === ']' && !first) {
        this.pos++;
        return { kind: 'class', negated, chars, hasRange };
      }
      first = false;
      if (ch === '\\') {
        this.pos++;
        if (this.pos >= this.pattern.length) break;
        const esc = this.pattern[this.pos++];
        if (esc === 'w' || esc === 'W' || esc === 'd' || esc === 'D' || esc === 's' || esc === 'S') {
          hasRange = true;
        } else {
          chars.add(esc);
        }
        continue;
      }
      if (ch === '-' && chars.size > 0 && this.pattern[this.pos + 1] !== ']') {
        hasRange = true;
      }
      chars.add(ch);
      this.pos++;
    }

    throw new ConfigError('Custom secret pattern has an unclosed character class.');
  }

  private parseEscape(): CharSummary {
    this.pos++; // consume '\'
    if (this.pos >= this.pattern.length) {
      throw new ConfigError('Custom secret pattern ends with a trailing backslash.');
    }
    const esc = this.pattern[this.pos++];
    if (esc >= '1' && esc <= '9') {
      throw new ConfigError('Custom secret pattern rejected: numeric backreferences are not supported.');
    }
    if (esc === 'k') {
      throw new ConfigError('Custom secret pattern rejected: named backreferences are not supported.');
    }
    if (esc === 'd') return { kind: 'digit' };
    if (esc === 'w') return { kind: 'word' };
    if (esc === 's') return { kind: 'space' };
    if (esc === 'D' || esc === 'W' || esc === 'S') return { kind: 'complex' };
    if (esc === 'b' || esc === 'B') return { kind: 'complex' };
    if (esc === 'x') {
      this.pos += 2;
      return { kind: 'complex' };
    }
    if (esc === 'u') {
      if (this.pattern[this.pos] === '{') {
        while (this.pos < this.pattern.length && this.pattern[this.pos] !== '}') this.pos++;
        if (this.pos < this.pattern.length) this.pos++;
      } else {
        this.pos += 4;
      }
      return { kind: 'complex' };
    }
    return { kind: 'literal', ch: esc };
  }

  private parseOptionalQuantifier(): { isVariable: boolean; isRepeating: boolean; min: number } {
    if (this.pos >= this.pattern.length) {
      return { isVariable: false, isRepeating: false, min: 1 };
    }
    const ch = this.pattern[this.pos];
    if (ch === '*' || ch === '+' || ch === '?') {
      this.pos++;
      if (this.pos < this.pattern.length && this.pattern[this.pos] === '?') {
        this.pos++; // lazy modifier
      }
      return {
        isVariable: true,
        isRepeating: ch === '*' || ch === '+',
        min: ch === '+' ? 1 : 0,
      };
    }
    if (ch === '{') {
      const m = /^\{\s*(\d+)\s*(?:,\s*(\d*)\s*)?\}/.exec(this.pattern.slice(this.pos));
      if (!m) {
        // Literal '{' when not a valid quantifier in JS non-unicode mode
        return { isVariable: false, isRepeating: false, min: 1 };
      }
      this.pos += m[0].length;
      if (this.pos < this.pattern.length && this.pattern[this.pos] === '?') {
        this.pos++;
      }
      const min = Number(m[1]);
      const hasComma = m[0].includes(',');
      const max = hasComma ? (m[2] === '' ? Infinity : Number(m[2])) : min;

      if (min > MAX_CUSTOM_QUANTIFIER_BOUND || (Number.isFinite(max) && max > MAX_CUSTOM_QUANTIFIER_BOUND)) {
        throw new ConfigError(
          `Custom secret pattern rejected: repetition bound exceeds ${MAX_CUSTOM_QUANTIFIER_BOUND}.`
        );
      }
      if (max < min) {
        throw new ConfigError('Custom secret pattern has an invalid quantifier range.');
      }

      const isVariable = max > min || max === Infinity;
      const isRepeating = max > 1 || max === Infinity;
      return { isVariable, isRepeating, min };
    }
    return { isVariable: false, isRepeating: false, min: 1 };
  }
}

function validateCustomFlags(flags: string): string {
  const seen = new Set<string>();
  for (const ch of flags) {
    if (!ALLOWED_CUSTOM_REGEX_FLAGS.has(ch)) {
      throw new ConfigError(`Custom secret pattern has unsupported regex flag "${ch}".`);
    }
    if (seen.has(ch)) {
      throw new ConfigError(`Custom secret pattern has duplicate regex flag "${ch}".`);
    }
    seen.add(ch);
  }
  seen.add('g');
  return Array.from(seen).join('');
}

/**
 * Compile a user-provided regex pattern safely using structural AST-like validation
 * to reject nested quantifiers, ambiguous alternations, backreferences, lookarounds,
 * excessive repetition bounds, and unsupported flags.
 */
export function compileSafeCustomRegex(pattern: string, flags = 'g'): RegExp {
  if (typeof pattern !== 'string' || !pattern || pattern.length > MAX_CUSTOM_PATTERN_LENGTH) {
    throw new ConfigError(
      `Custom secret pattern must be between 1 and ${MAX_CUSTOM_PATTERN_LENGTH} characters.`
    );
  }

  const normalizedFlags = validateCustomFlags(flags);
  new RegexStructuralValidator(pattern).validate();

  try {
    return new RegExp(pattern, normalizedFlags);
  } catch (err) {
    throw new ConfigError(`Invalid custom secret regex: ${(err as Error).message}`);
  }
}
