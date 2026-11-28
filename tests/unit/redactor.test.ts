// tests/unit/redactor.test.ts
import {
  REDACTED_MARKER,
  redactEvidence,
  redactSecret,
  sanitizeErrorMessage,
} from '../../src/utils/redaction/redactor';

describe('Secret Redaction', () => {
  test('redactSecret completely masks values without leaking prefixes', () => {
    expect(redactSecret('sk-1234567890abcdef1234567890')).toBe(REDACTED_MARKER);
    expect(redactSecret('abcd')).toBe(REDACTED_MARKER);
    expect(redactSecret('')).toBe('');
    expect(redactSecret(undefined)).toBe('');
  });

  test('redactEvidence masks known secret literals and credential patterns', () => {
    const rawSecret = 'my_super_secret_token_987654';
    const openaiKey = 'sk-proj-abcdefghijklmnopqrstuvwxyz123456';
    const githubPat = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';
    const awsKey = 'AKIAIOSFODNN7EXAMPLE';
    const dbUrl = 'postgres://admin:s3cr3tPass!@db.internal:5432/prod';

    const input = [
      `CUSTOM=${rawSecret}`,
      `OPENAI=${openaiKey}`,
      `GH=${githubPat}`,
      `AWS=${awsKey}`,
      `DB=${dbUrl}`,
    ].join(' | ');

    const redacted = redactEvidence(input, [rawSecret], 500);

    expect(redacted).not.toContain(rawSecret);
    expect(redacted).not.toContain(openaiKey);
    expect(redacted).not.toContain(githubPat);
    expect(redacted).not.toContain(awsKey);
    expect(redacted).not.toContain('s3cr3tPass!');
    expect(redacted).toContain('postgres://admin:[REDACTED]@db.internal:5432/prod');
  });

  test('sanitizeErrorMessage strips secrets from thrown errors', () => {
    const err = new Error('Auth failed with token ghp_1234567890abcdefghijklmnopqrstuvwxyz');
    const safe = sanitizeErrorMessage(err);
    expect(safe).not.toContain('ghp_1234567890');
    expect(safe).toContain(REDACTED_MARKER);
  });
});
