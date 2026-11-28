// src/scanners/environment/utils/valueClassifier.ts
// Classifies sensitive variable names, public vs credential distinction, and unsafe config values.

import { isPlaceholderValue } from '../../secrets/utils/contextAnalyzer';

const DEFAULT_SENSITIVE_INDICATORS = [
  'SECRET',
  'PRIVATE',
  'PASSWORD',
  'PASSWD',
  'PWD',
  'TOKEN',
  'API_KEY',
  'APIKEY',
  'ACCESS_KEY',
  'AUTH_KEY',
  'CREDENTIALS',
  'SIGNING_KEY',
  'DATABASE_URL',
  'DB_URL',
  'CONNECTION_STRING',
];

const PUBLIC_SAFE_NAME_INDICATORS = [
  'URL',
  'URI',
  'ENDPOINT',
  'HOST',
  'PORT',
  'REGION',
  'ENV',
  'MODE',
  'VERSION',
  'TITLE',
  'NAME',
  'ORIGIN',
  'DOMAIN',
  'GA_ID',
  'GTM_ID',
  'ANALYTICS',
  'PUBLISHABLE',
  'PUBLIC_KEY',
  'CLIENT_ID',
];

/**
 * Determine whether a variable name suggests a sensitive credential
 * rather than intentionally public configuration (e.g., API_URL, CLIENT_ID).
 */
export function isSensitiveVarName(
  key: string,
  extraSensitiveNames: readonly string[] = [],
  allowedPublicVars: readonly string[] = []
): boolean {
  if (allowedPublicVars.includes(key)) return false;

  const upper = key.toUpperCase();
  if (extraSensitiveNames.some((s) => upper === s.toUpperCase() || upper.includes(s.toUpperCase()))) {
    return true;
  }

  const hasSensitive = DEFAULT_SENSITIVE_INDICATORS.some((ind) => upper.includes(ind));
  if (!hasSensitive) return false;

  // Distinguish DATABASE_URL / CONNECTION_STRING from harmless API_URL
  if (upper === 'DATABASE_URL' || upper === 'DB_URL' || upper.includes('CONNECTION_STRING')) {
    return true;
  }

  // If it explicitly ends with _URL / _ENDPOINT / _HOST and doesn't say SECRET/PASSWORD/TOKEN, treat as public-safe
  const isSafeEndpoint =
    PUBLIC_SAFE_NAME_INDICATORS.some((p) => upper.endsWith(`_${p}`)) &&
    !['SECRET', 'PASSWORD', 'TOKEN', 'PRIVATE'].some((s) => upper.includes(s));

  return !isSafeEndpoint;
}

export function isWeakOrPlaceholderFallback(value: string): boolean {
  const lower = value.trim().toLowerCase();
  if (!lower) return true;
  if (isPlaceholderValue(lower)) return true;
  return ['secret', 'default', 'dev', 'development', 'fallback', 'test123', 'admin', 'root'].includes(
    lower
  );
}

export function isDevelopmentUrl(value: string): boolean {
  const lower = value.trim().toLowerCase();
  return (
    /^http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?/.test(lower) ||
    /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/.test(lower)
  );
}
