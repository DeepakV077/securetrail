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
  'your_api_token',
  'your-api-token',
  'your_token',
  'your_access_token',
  'your_refresh_token',
  'your_client_secret',
  'your_secret',
  'your_password',
  'replace_with',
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

const NON_CREDENTIAL_DESCRIPTOR_SUFFIX_RE =
  /(?:Error|Err|Message|Msg|Hint|Placeholder|Label|Title|Text|Description|Desc|Prompt|Tooltip|Helper|Header|Headers|Param|Params|Query|Cookie|Field|Fields|Column|Name|EnvVar|EnvKey|Path|Route|Endpoint|Url|Uri|Dir|File|FilePath|Prefix|Suffix|Pattern|Regex|Format|Type|Length|MinLength|MaxLength|MinLen|MaxLen|Rule|Schema|Status|State|Mode|Event|Action|I18nKey)$/i;

const UI_ATTR_RE =
  /\b(?:placeholder|aria-label|aria-description|title|alt|htmlFor|data-testid)\s*=\s*['"`]/i;

const CANONICAL_HEADER_OR_FIELD_IDENTIFIERS = new Set([
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-client-secret',
  'authorization',
  'access_token',
  'refresh_token',
  'id_token',
  'auth_token',
  'client_secret',
  'api_key',
  'secret_key',
  'private_key',
  'signing_key',
  'password',
]);

const UI_VALIDATION_PHRASE_RE =
  /\b(?:must be|cannot be|can not be|should be|at least|at most|characters?|invalid|incorrect|required|missing|failed|enter your|please|mismatch|do not match|does not match|too short|too long|confirm your|re-enter|forgot)\b/i;

const PASSWORD_KEY_RE = /(?:password|passwd|pwd|db_pass|admin_pass)/i;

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

function normalizeIdToken(input: string): string {
  return input.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
}

export function isKeyNameEchoValue(variableName: string | undefined, value: string): boolean {
  const lower = value.trim().toLowerCase();
  if (!lower) return false;
  if (CANONICAL_HEADER_OR_FIELD_IDENTIFIERS.has(lower)) return true;
  if (variableName) {
    const normVar = normalizeIdToken(variableName);
    const normVal = normalizeIdToken(value);
    if (normVar.length >= 4 && normVal === normVar) return true;
  }
  return false;
}

export function isPathOrRouteValue(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return false;
  if (/^(?:\/|\.\.?\/|~\/)[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/.test(trimmed)) {
    return trimmed.includes('/');
  }
  // Namespace/error-code paths like "auth/weak-password" or "auth/invalid-api-key"
  if (/^[a-z][a-z0-9_-]{1,30}(?:\/[a-z][a-z0-9._-]{1,40})+$/.test(trimmed)) {
    return true;
  }
  return false;
}

export function isEnvReferenceNameValue(value: string): boolean {
  return /^[A-Z][A-Z0-9_]{3,60}_(?:KEY|TOKEN|SECRET|PASSWORD|PASS|URI|URL|CREDENTIAL|AUTH)$/.test(
    value.trim()
  );
}

export function isNonCredentialDescriptorAssignment(
  variableName: string | undefined,
  lineText: string
): boolean {
  if (UI_ATTR_RE.test(lineText)) return true;
  if (!variableName) return false;
  return NON_CREDENTIAL_DESCRIPTOR_SUFFIX_RE.test(variableName);
}

export function isUiProseMessage(
  value: string,
  variableName: string | undefined
): boolean {
  const trimmed = value.trim();
  if (!/\s/.test(trimmed)) return false;
  const words = trimmed.split(/\s+/).filter(Boolean);
  if (words.length < 2) return false;

  const isPasswordVar = Boolean(variableName && PASSWORD_KEY_RE.test(variableName));
  if (isPasswordVar) {
    // Safeguard: human passphrases can contain spaces; only mark password values as prose
    // when they clearly resemble UI validation/error copy.
    return UI_VALIDATION_PHRASE_RE.test(trimmed);
  }

  // Machine credential fields (apiKey, clientSecret, accessToken, etc.) almost never hold
  // multi-word prose sentences or UI text unless they begin with "Bearer ".
  if (/^Bearer\s+\S+$/i.test(trimmed)) return false;
  const alphaWords = words.filter((w) => /^[A-Za-z.,!?'"()-]+$/.test(w));
  return alphaWords.length >= 2 && (words.length >= 3 || UI_VALIDATION_PHRASE_RE.test(trimmed));
}

export function isPublicClientCredentialContext(
  variableName: string | undefined,
  lineText: string,
  ruleId?: string
): boolean {
  if (ruleId !== 'SEC-SECRET-011') return false;
  const combined = `${variableName ?? ''} ${lineText}`;
  return /(?:NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|firebaseConfig|firebaseOptions|firebase_config)/i.test(
    combined
  );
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

  // Common snake_case/UPPER_SNAKE documentation template names like YOUR_ACCESS_TOKEN_HERE
  if (/^(?:your|insert|replace|enter|put|add)_[a-z0-9_]+$/.test(lower) || /^[a-z0-9_]+_here$/.test(lower)) {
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
  gitStatus?: GitFileStatus,
  ruleId?: string,
  variableNameOverride?: string
): ContextSignals {
  const trimmed = lineText.trim();
  const isComment =
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('/*');

  const variableName = variableNameOverride ?? extractVariableName(lineText);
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
    isKeyNameEcho: isKeyNameEchoValue(variableName, matchedValue),
    isPathOrRoute: isPathOrRouteValue(matchedValue),
    isNonCredentialDescriptor: isNonCredentialDescriptorAssignment(variableName, lineText),
    isProseMessage: isUiProseMessage(matchedValue, variableName),
    isEnvReferenceName: isEnvReferenceNameValue(matchedValue),
    isPublicClientIdentifier: isPublicClientCredentialContext(variableName, lineText, ruleId),
  };
}
