import { compilePathGlob } from './globMatcher';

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
  matches: (value: string) => boolean;
}

export interface CompiledIgnoreMatcher {
  rules: CompiledIgnoreRule[];
  diagnostics: IgnoreRuleDiagnostic[];
  isIgnored: (relPosixPath: string, name: string, isDirectory: boolean) => boolean;
  hasPotentialNegationUnder: (relDirPosix: string) => boolean;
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
    const matches = compilePathGlob(pat, {
      unanchored: !anchored, descendants: true, question: true, optionalDirectory: true,
    });

    const prefixLiteral = !pat.includes('*') && !pat.includes('?') ? pat : undefined;

    rules.push({
      raw: cleaned,
      negated,
      dirOnly,
      anchored,
      prefixLiteral,
      matches,
    });
  }

  function ruleMatches(rule: CompiledIgnoreRule, relPosix: string, isDirectory: boolean): boolean {
    if (rule.dirOnly && !isDirectory) {
      const slashIdx = relPosix.lastIndexOf('/');
      if (slashIdx === -1) return false;
      const parentDir = relPosix.slice(0, slashIdx);
      return rule.matches(parentDir);
    }
    return rule.matches(relPosix);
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
        if (rule.matches(normDir)) return true;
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
