// src/reporting/utils/redactionGuard.ts
// Sanitizes untrusted strings against secret leakage and ANSI/terminal-control injection.

import { redactEvidence } from '../../utils/redaction/redactor';

// Matches ANSI CSI/OSC escape sequences and ASCII control chars (excluding ordinary space)
const ANSI_ESCAPE_RE = /\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))/g;
const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

/**
 * Strip ANSI escape sequences and dangerous terminal control characters
 * while preserving readable ordinary text.
 */
export function stripTerminalControlChars(input: string): string {
  if (!input) return '';
  return input
    .replace(ANSI_ESCAPE_RE, '')
    .replace(/\r?\n|\t/g, ' ')
    .replace(CONTROL_CHARS_RE, '');
}

/**
 * Apply both secret redaction and terminal-control stripping to any untrusted output string.
 */
export function sanitizeReportText(input: string, maxLength = 1000): string {
  if (!input) return '';
  const stripped = stripTerminalControlChars(input);
  return redactEvidence(stripped, [], maxLength);
}

/**
 * Deeply sanitize finding metadata without mutating the original object.
 */
export function sanitizeMetadataRecord(
  metadata: Record<string, unknown> | undefined
): Record<string, unknown> | null {
  if (!metadata || Object.keys(metadata).length === 0) return null;

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(metadata).sort()) {
    const val = metadata[key];
    if (val === undefined) continue;
    if (typeof val === 'string') {
      out[key] = sanitizeReportText(val, 500);
    } else if (Array.isArray(val)) {
      out[key] = val.map((item) =>
        typeof item === 'string' ? sanitizeReportText(item, 500) : item
      );
    } else if (val !== null && typeof val === 'object') {
      out[key] = sanitizeMetadataRecord(val as Record<string, unknown>);
    } else {
      out[key] = val;
    }
  }

  return Object.keys(out).length > 0 ? out : null;
}
