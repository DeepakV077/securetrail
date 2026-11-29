import * as fs from 'fs';
import * as path from 'path';

export interface IgnoreRuleDiagnostic {
  pattern: string;
  code: 'INVALID_IGNORE_PATTERN';
  message: string;
}

export interface CompiledIgnoreRule {
  raw: string;
  negated: boolean;
  dirOnly: boolean;
  anchored: boolean;
  prefixLiteral?: string;
  regex: RegExp;
}

export interface CompiledIgnoreMatcher {
  rules: CompiledIgnoreRule[];
  diagnostics: IgnoreRuleDiagnostic[];
  isIgnored: (relPosixPath: string, name: string, isDirectory: boolean) => boolean;
  hasPotentialNegationUnder: (relDirPosix: string) => boolean;
}

function escapeRegexChar(ch: string): string {
  return /[.+^${}()|[\]\\]/.test(ch) ? `\\${ch}` : ch;
}

function globToRegexSource(pattern: string): string {
  let out = '';
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] === '*' && pattern[i + 1] === '*') {
      if (pattern[i + 2] === '/') {
        out += '(?:.+/)?';
        i += 3;
      } else {
        out += '.*';
        i += 2;
      }
    } else if (pattern[i] === '*') {
      out += '[^/]*';
      i += 1;
    } else if (pattern[i] === '?') {
      out += '[^/]';
      i += 1;
    } else {
      out += escapeRegexChar(pattern[i]);
      i += 1;
    }
  }
  return out;
}

function isRootEscapingPattern(pattern: string): boolean {
  const norm = pattern.replace(/\\/g, '/');
  return (
    norm === '..' ||
    norm.startsWith('../') ||
    norm.includes('/../') ||
    norm.endsWith('/..') ||
    norm.startsWith('/../')
  );
}

/**
 * Compile .securetrailignore / excludeDirs patterns into an ordered matcher
 * supporting *.js, **\/*.js, sub/, /a.js, !negation, !dir/, spaces, and Unicode,
 * while rejecting root-escaping (..) patterns with explicit diagnostics.
 */
export function compileIgnoreRules(patterns: readonly string[]): CompiledIgnoreMatcher {
  const rules: CompiledIgnoreRule[] = [];
  const diagnostics: IgnoreRuleDiagnostic[] = [];

  for (const rawEntry of patterns) {
    const cleaned = rawEntry.replace(/\r$/, '').trim();
    if (!cleaned || cleaned.startsWith('#')) continue;

    const negated = cleaned.startsWith('!');
    let pat = (negated ? cleaned.slice(1) : cleaned).replace(/\\/g, '/');
    if (!pat) continue;

    if (isRootEscapingPattern(pat)) {
      diagnostics.push({
        pattern: cleaned,
        code: 'INVALID_IGNORE_PATTERN',
        message: `Rejected ignore pattern "${cleaned}" that attempts to escape project root`,
      });
      continue;
    }

    const dirOnly = pat.endsWith('/');
    if (dirOnly) {
      pat = pat.replace(/\/+$/, '');
    }
    if (!pat) continue;

    const hasLeadingSlash = pat.startsWith('/');
    if (hasLeadingSlash) {
      pat = pat.slice(1);
    }
    if (!pat) continue;

    const anchored = hasLeadingSlash || pat.includes('/');
    const globSrc = globToRegexSource(pat);
    const regex = anchored
      ? new RegExp(`^${globSrc}(?:/.*)?$`)
      : new RegExp(`(?:^|/)${globSrc}(?:/.*)?$`);

    const prefixLiteral = !pat.includes('*') && !pat.includes('?') ? pat : undefined;

    rules.push({
      raw: cleaned,
      negated,
      dirOnly,
      anchored,
      prefixLiteral,
      regex,
    });
  }

  function ruleMatches(rule: CompiledIgnoreRule, relPosix: string, isDirectory: boolean): boolean {
    if (rule.dirOnly && !isDirectory) {
      const slashIdx = relPosix.lastIndexOf('/');
      if (slashIdx === -1) return false;
      const parentDir = relPosix.slice(0, slashIdx);
      return rule.regex.test(parentDir);
    }
    return rule.regex.test(relPosix);
  }

  return {
    rules,
    diagnostics,
    isIgnored(relPosixPath: string, _name: string, isDirectory: boolean): boolean {
      const normPath = relPosixPath.replace(/\\/g, '/').replace(/^\/+/, '');
      let ignored = false;
      for (const rule of rules) {
        if (ruleMatches(rule, normPath, isDirectory)) {
          ignored = !rule.negated;
        }
      }
      return ignored;
    },
    hasPotentialNegationUnder(relDirPosix: string): boolean {
      const normDir = relDirPosix.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
      if (!normDir) return false;
      for (const rule of rules) {
        if (!rule.negated) continue;
        if (rule.regex.test(normDir)) return true;
        if (!rule.anchored) return true;
        if (rule.prefixLiteral) {
          if (
            rule.prefixLiteral === normDir ||
            rule.prefixLiteral.startsWith(normDir + '/') ||
            normDir.startsWith(rule.prefixLiteral + '/')
          ) {
            return true;
          }
        } else {
          return true;
        }
      }
      return false;
    },
  };
}

/**
 * Load ignore patterns from .securetrailignore in root (distinct from .gitignore).
 * Preserves CRLF/LF, spaces, Unicode, glob, and negation rules.
 */
export function loadIgnoreList(root: string): string[] {
  const ignorePath = path.join(root, '.securetrailignore');
  if (!fs.existsSync(ignorePath)) return [];
  return fs
    .readFileSync(ignorePath, 'utf-8')
    .split(/\r\n|\r|\n/)
    .map((l) => l.replace(/^\uFEFF/, '').trim())
    .filter((l) => l && !l.startsWith('#'));
}