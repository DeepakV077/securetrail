// tests/unit/findings.test.ts
import { computeFingerprint, normalizeRelativePath } from '../../src/core/findings/fingerprint';
import { deduplicateFindings, normalizeFinding } from '../../src/core/findings/normalizer';
import { RawFinding } from '../../src/core/findings/finding';

describe('Findings Normalization, Fingerprinting & Deduplication', () => {
  const root = process.platform === 'win32' ? 'C:\\repo' : '/repo';

  test('computeFingerprint is deterministic across path separators', () => {
    const fpWin = computeFingerprint({
      ruleId: 'SEC-ENV-001',
      scanner: 'environment',
      file: 'src\\config\\env.ts',
      startLine: 12,
      discriminator: 'API_KEY',
    });
    const fpPosix = computeFingerprint({
      ruleId: 'SEC-ENV-001',
      scanner: 'environment',
      file: 'src/config/env.ts',
      startLine: 12,
      discriminator: 'API_KEY',
    });

    expect(fpWin).toBe(fpPosix);
    expect(fpWin).toHaveLength(64);
  });

  test('normalizeRelativePath converts paths to POSIX relative paths', () => {
    const rel = normalizeRelativePath(root, `${root}/src/index.ts`);
    expect(rel).toBe('src/index.ts');
  });

  test('normalizeFinding redacts secrets and strips forbidden metadata keys', () => {
    const secret = 'sk-proj-abcdefghijklmnopqrstuvwxyz123456';
    const raw: RawFinding = {
      ruleId: 'SEC-SECRET-001',
      scanner: 'secrets',
      title: 'Exposed API key',
      description: `Found secret ${secret}`,
      severity: 'critical',
      confidence: 'high',
      location: { file: `${root}/src/app.ts`, startLine: 0 },
      evidence: `const key = "${secret}";`,
      remediation: 'Move key to secret manager.',
      metadata: {
        rawValue: secret,
        secret,
        keyName: 'OPENAI_KEY',
      },
    };

    const normalized = normalizeFinding(raw, root, [secret]);
    expect(normalized.id).toMatch(/^st_[a-f0-9]{12}$/);
    expect(normalized.location.startLine).toBe(1);
    expect(normalized.location.file).toBe('src/app.ts');
    expect(normalized.description).not.toContain(secret);
    expect(normalized.redactedEvidence).not.toContain(secret);
    expect(normalized.metadata).toEqual({ keyName: 'OPENAI_KEY' });
  });

  test('deduplicateFindings keeps highest severity/confidence per fingerprint', () => {
    const base: RawFinding = {
      ruleId: 'SEC-ENV-002',
      scanner: 'environment',
      title: 'Missing env var',
      description: 'Missing DB_URL',
      severity: 'medium',
      confidence: 'low',
      location: { file: `${root}/src/db.ts`, startLine: 5 },
      remediation: 'Add DB_URL to .env',
      fingerprintDiscriminator: 'DB_URL',
    };

    const f1 = normalizeFinding(base, root);
    const f2 = normalizeFinding({ ...base, severity: 'high', confidence: 'high' }, root);

    const deduped = deduplicateFindings([f1, f2]);
    expect(deduped).toHaveLength(1);
    expect(deduped[0].severity).toBe('high');
    expect(deduped[0].confidence).toBe('high');
  });
});
