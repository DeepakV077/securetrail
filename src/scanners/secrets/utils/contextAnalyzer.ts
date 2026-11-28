// src/scanners/secrets/utils/contextAnalyzer.ts
// Context analysis for reducing false positives (placeholders, examples, comments, test fixtures).

import { ContextSignals } from '../types';
import { GitFileStatus } from '../../../utils/git/gitContext';

const DEFAULT_PLACEHOLDERS = [
  'example',
  'sample',
  'placeholder',
  'changeme',
  'change_me',
  'replace_me',
  'your_api_key',
  'your-api-key',
  'your_token',
  'your_secret',
  'your_password',
  'dummy',
  'fake',
  'mock',
  'test_key',
  'test-key',
  'test_secret',
  'redacted',
  'xxxxxxxx',
  '00000000',
  '12345678',
  'localhost',
  'undefined',
  'null',
];

const ENV_TEMPLATE_FILE_RE = /(?:^|\/)\.env\.(?:example|sample|template|dist)$/i;
const TEST_FIXTURE_FILE_RE = /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures?|spec)(?:\/|$)|\.(?:test|spec)\.[jt]sx?$/i;
const DOC_FILE_RE = /(?:^|\/)(?:README|CHANGELOG|CONTRIBUTING|docs?)(?:\/|\.|$)/i;

/**
 * Extract the left-hand variable or config field name on a line if present.
 */
export function extractVariableName(lineText: string): string | undefined {
  // JS/TS/YAML/JSON/env/Python assignment: KEY = "val" or "key": "val" or key: val
  const match = lineText.match(
    /(?:const|let|var|export)?\s*['"]?([A-Za-z_][A-Za-z0-9_.-]{1,64})['"]?\s*[:=]/
  );
  return match?.[1];
}

/**
 * Check if a candidate value looks like a placeholder or repeated-character dummy.
 */
export function isPlaceholderValue(
  value: string,
  extraPlaceholders: readonly string[] = []
): boolean {
  const lower = value.trim().toLowerCase();
  if (!lower) return true;

  // Template variables like ${API_KEY}, {{SECRET}}, <YOUR_KEY>
  if (/^\$\{.+\}$/.test(lower) || /^\{\{.+\}\}$/.test(lower) || /^<[^>]+>$/.test(lower)) {
    return true;
  }

  // Repeated single character (e.g., "aaaaaaaaaaaa", "********")
  if (/^(.)\1{5,}$/.test(lower)) {
    return true;
  }

  const allPlaceholders = [...DEFAULT_PLACEHOLDERS, ...extraPlaceholders];
  for (const p of allPlaceholders) {
    const pLower = p.toLowerCase();
    if (lower === pLower || lower.includes(pLower)) {
      return true;
    }
  }

  return false;
}

/**
 * Analyze surrounding line and file path context for a candidate secret match.
 */
export function analyzeMatchContext(
  relPosixFile: string,
  lineText: string,
  matchedValue: string,
  extraPlaceholders: readonly string[] = [],
  gitStatus?: GitFileStatus
): ContextSignals {
  const trimmed = lineText.trim();
  const isComment =
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*');

  const variableName = extractVariableName(lineText);
  const isAssignment = Boolean(variableName);
  const baseName = relPosixFile.split('/').pop()?.toLowerCase() ?? '';
  const isEnvTemplate = ENV_TEMPLATE_FILE_RE.test(relPosixFile);
  const isEnvFile = !isEnvTemplate && baseName.startsWith('.env');

  return {
    variableName,
    isAssignment,
    isComment,
    isTestFixture: TEST_FIXTURE_FILE_RE.test(relPosixFile),
    isExampleOrDoc: DOC_FILE_RE.test(relPosixFile),
    isPlaceholder: isPlaceholderValue(matchedValue, extraPlaceholders),
    isEnvTemplate,
    isEnvFile,
    gitStatus,
    surroundingText: lineText,
  };
}
