// tests/unit/secretDetectors.test.ts
import { detectConnectionStrings } from '../../src/scanners/secrets/detectors/connectionStringDetector';
import {
  calculateShannonEntropy,
  detectHighEntropySecrets,
} from '../../src/scanners/secrets/detectors/entropyDetector';
import { detectGenericSecrets } from '../../src/scanners/secrets/detectors/genericDetector';
import { detectPrivateKeys } from '../../src/scanners/secrets/detectors/privateKeyDetector';
import { detectProviderSecrets } from '../../src/scanners/secrets/detectors/providerPatterns';
import { classifySecretConfidence } from '../../src/scanners/secrets/utils/confidence';
import { analyzeMatchContext } from '../../src/scanners/secrets/utils/contextAnalyzer';
import { compileSafeCustomRegex } from '../../src/scanners/secrets/utils/regexSafety';
import { ConfigError } from '../../src/core/errors/scanErrors';

// Synthetic tokens constructed to match formats without using any real credentials
const SYNTH_AWS_ID = 'AKIA' + '9KMP2XQ8VL4NR7WZ';
const SYNTH_AWS_SECRET = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY9KMP2XQ8VL';
const SYNTH_GH_PAT = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_GL_PAT = 'glpat-' + 'k9mP2xQ8vL4nR7wZ1jF5h';
const SYNTH_OPENAI = 'sk-proj-' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_OPENROUTER = 'sk-or-v1-' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_ANTHROPIC = 'sk-ant-api03-' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
const SYNTH_STRIPE = 'sk_live_' + '51ABCDEFGHIJKLMNOPQRSTUV';
const SYNTH_SLACK = 'xoxb-' + '918273645012-9182736450123-k9mP2xQ8vL4nR7wZ';
const SYNTH_SLACK_HOOK =
  'https://hooks.slack.com/services/T00000000/B00000000/0000000000000000';
const SYNTH_FIREBASE = 'AIza' + 'SyA9kM2pQ7vL4nR8wZ1jF5hC3bN6yT0xE9q';
const SYNTH_SUPABASE = 'sbp_' + '0123456789abcdef0123456789abcdef01234567';
const SYNTH_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ.' +
  'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

describe('Secret Detectors — Positive, Negative & Context', () => {
  test('detects all supported provider patterns', () => {
    const lines = [
      `AWS_ACCESS_KEY_ID=${SYNTH_AWS_ID}`,
      `aws_secret_access_key = "${SYNTH_AWS_SECRET}"`,
      `const gh = "${SYNTH_GH_PAT}";`,
      `const gl = "${SYNTH_GL_PAT}";`,
      `const oa = "${SYNTH_OPENAI}";`,
      `const orKey = "${SYNTH_OPENROUTER}";`,
      `const ant = "${SYNTH_ANTHROPIC}";`,
      `const stripe = "${SYNTH_STRIPE}";`,
      `const slack = "${SYNTH_SLACK}";`,
      `const hook = "${SYNTH_SLACK_HOOK}";`,
      `const fb = "${SYNTH_FIREBASE}";`,
      `const sb = "${SYNTH_SUPABASE}";`,
      `const jwt = "${SYNTH_JWT}";`,
      `const auth = "Bearer ${'A'.repeat(24)}";`,
    ];

    const matches = detectProviderSecrets(lines);
    const ruleIds = new Set(matches.map((m) => m.ruleId));

    expect(ruleIds).toContain('SEC-SECRET-001');
    expect(ruleIds).toContain('SEC-SECRET-002');
    expect(ruleIds).toContain('SEC-SECRET-003');
    expect(ruleIds).toContain('SEC-SECRET-004');
    expect(ruleIds).toContain('SEC-SECRET-005');
    expect(ruleIds).toContain('SEC-SECRET-006');
    expect(ruleIds).toContain('SEC-SECRET-007');
    expect(ruleIds).toContain('SEC-SECRET-008');
    expect(ruleIds).toContain('SEC-SECRET-009');
    expect(ruleIds).toContain('SEC-SECRET-010');
    expect(ruleIds).toContain('SEC-SECRET-011');
    expect(ruleIds).toContain('SEC-SECRET-012');
    expect(ruleIds).toContain('SEC-SECRET-014');
    expect(ruleIds).toContain('SEC-SECRET-015');
  });

  test('detects database connection strings with embedded credentials', () => {
    const lines = [
      'DATABASE_URL=postgres://admin:S3cr3tPass!@db.example.com:5432/app',
      'MONGO_URI="mongodb+srv://user:myPass99@cluster0.example.net/mydb"',
      'SAFE_URL="https://example.com/api/v1/health"',
    ];
    const matches = detectConnectionStrings(lines);
    expect(matches).toHaveLength(2);
    expect(matches.every((m) => m.ruleId === 'SEC-SECRET-013')).toBe(true);
  });

  test('detects multiline private key blocks', () => {
    const lines = [
      'const key = `',
      '-----BEGIN RSA PRIVATE KEY-----',
      'MIIEowIBAAKCAQEAtestline1',
      'MIIEowIBAAKCAQEAtestline2',
      '-----END RSA PRIVATE KEY-----',
      '`;',
    ];
    const matches = detectPrivateKeys(lines);
    expect(matches).toHaveLength(1);
    expect(matches[0].ruleId).toBe('SEC-SECRET-016');
    expect(matches[0].startLine).toBe(2);
    expect(matches[0].endLine).toBe(5);
  });

  test('detects generic password/credential assignments and custom rules', () => {
    const lines = [
      'const dbPassword = "MyProdPassword!2026";',
      'const serviceApiKey = "custom_token_value_998877";',
      'const internal = "MYORG_9988776655443322";',
    ];
    const matches = detectGenericSecrets(lines, false, [
      { id: 'SEC-CUSTOM-001', name: 'MyOrgToken', pattern: 'MYORG_[0-9]{16}' },
    ]);
    const ruleIds = matches.map((m) => m.ruleId);
    expect(ruleIds).toContain('SEC-SECRET-017');
    expect(ruleIds).toContain('SEC-SECRET-018');
    expect(ruleIds).toContain('SEC-CUSTOM-001');
  });

  test('detects high-entropy hex and base64 tokens only in credential context (never critical)', () => {
    expect(calculateShannonEntropy('aaaaaaaaaaaa')).toBe(0);
    expect(calculateShannonEntropy('a1b2c3d4e5f60718293a4b5c6d7e8f90')).toBeGreaterThan(3.0);

    const lines = [
      'const signingSecret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";',
      'const apiToken = "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=";',
      'const commitSha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";', // neutral var name
    ];
    const matches = detectHighEntropySecrets(lines);
    expect(matches).toHaveLength(2);
    expect(matches.every((m) => m.severity !== 'critical')).toBe(true);
  });

  test('suppresses placeholders and .env.example templates, but flags real provider keys in tests', () => {
    const placeholderCtx = analyzeMatchContext('src/cfg.ts', 'const apiKey = "your_api_key_here";', 'your_api_key_here');
    const placeholderRes = classifySecretConfidence('high', 'high', placeholderCtx, false);
    expect(placeholderRes.shouldSuppress).toBe(true);

    const templateCtx = analyzeMatchContext('.env.example', 'DB_PASSWORD=changeme123', 'changeme123');
    const templateRes = classifySecretConfidence('medium', 'medium', templateCtx, false);
    expect(templateRes.shouldSuppress).toBe(true);

    const testRealCtx = analyzeMatchContext('tests/auth.test.ts', `const gh = "${SYNTH_GH_PAT}";`, SYNTH_GH_PAT);
    const testRealRes = classifySecretConfidence('high', 'critical', testRealCtx, true);
    expect(testRealRes.shouldSuppress).toBe(false);
    expect(testRealRes.severity).toBe('critical');
  });

  test('rejects unsafe ReDoS custom regexes', () => {
    expect(() => compileSafeCustomRegex('(a+)+$')).toThrow(ConfigError);
    expect(() => compileSafeCustomRegex('([a-zA-Z0-9]+)*')).toThrow(ConfigError);
  });
});
