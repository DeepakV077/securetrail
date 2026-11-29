import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ConfigError } from '../../src/core/errors/scanErrors';
import { detectGenericSecrets } from '../../src/scanners/secrets/detectors/genericDetector';
import {
  compileSafeCustomRegex,
  MAX_CUSTOM_MATCHES_PER_CHUNK,
  MAX_CUSTOM_PATTERN_LENGTH,
  MAX_CUSTOM_QUANTIFIER_BOUND,
} from '../../src/scanners/secrets/utils/regexSafety';

describe('M13.2.1 — Custom Regex Security Hardening', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  describe('Unsafe pattern rejection (structural validator)', () => {
    it.each([
      ['direct nested quantifier', '(a+)+'],
      ['deeply nested quantifier', '((a+))+'],
      ['nested class quantifier', '([a-z]+)*'],
      ['nested bounded variable quantifier', '(a{1,5})+'],
      ['non-capturing nested quantifier', '(?:a+b?)+'],
      ['ambiguous identical alternation', '(a|a)+'],
      ['ambiguous overlapping prefix alternation', '(foo|foobar)*'],
      ['ambiguous char-class alternation', '(\\w|\\d)+'],
      ['ambiguous wildcard alternation', '(a|.)+'],
      ['quantified empty-matchable alternation', '(a|)+'],
      ['adjacent overlapping wildcards', '.*.*'],
      ['adjacent overlapping literals', 'a+a+'],
      ['adjacent overlapping classes', '[a-z]+[a-z]+'],
      ['numeric backreference', '(a+)\\1'],
      ['named backreference', '(?<tok>[a-z]+)\\k<tok>'],
      ['positive lookahead', '(?=foo)bar_[a-z]{8}'],
      ['negative lookahead', '(?!foo)bar_[a-z]{8}'],
      ['positive lookbehind', '(?<=foo=)bar_[a-z]{8}'],
      ['negative lookbehind', '(?<!foo=)bar_[a-z]{8}'],
      ['unclosed group', '(abc_[a-z]+'],
      ['unclosed char class', '[a-z0-9+'],
      ['leading quantifier', '*abc'],
      ['excessive repetition bound', `tok_[a-z]{${MAX_CUSTOM_QUANTIFIER_BOUND + 1}}`],
      ['excessive max bound', `tok_[a-z]{1,${MAX_CUSTOM_QUANTIFIER_BOUND + 50}}`],
      ['inverted range bound', 'tok_[a-z]{10,5}'],
      ['excessive nesting depth', '(((((((tok_a)))))))'],
      ['exceeds max pattern length', 'a'.repeat(MAX_CUSTOM_PATTERN_LENGTH + 1)],
    ])('rejects %s without executing it', (_label, pattern) => {
      expect(() => compileSafeCustomRegex(pattern)).toThrow(ConfigError);
    });

    it('rejects unsupported, duplicate, and invalid flags', () => {
      expect(() => compileSafeCustomRegex('tok_[a-z]{8}', 'y')).toThrow(ConfigError);
      expect(() => compileSafeCustomRegex('tok_[a-z]{8}', 'd')).toThrow(ConfigError);
      expect(() => compileSafeCustomRegex('tok_[a-z]{8}', 'v')).toThrow(ConfigError);
      expect(() => compileSafeCustomRegex('tok_[a-z]{8}', 'ii')).toThrow(ConfigError);
      expect(() => compileSafeCustomRegex('tok_[a-z]{8}', 'z')).toThrow(ConfigError);
    });

    it('does not echo raw secret pattern content in ConfigError messages', () => {
      const sensitivePattern = '(secret_prefix_998877+)+';
      let caught: Error | undefined;
      try {
        compileSafeCustomRegex(sensitivePattern);
      } catch (err) {
        caught = err as Error;
      }
      expect(caught).toBeInstanceOf(ConfigError);
      expect(caught?.message).not.toContain('secret_prefix_998877');
    });
  });

  describe('Valid pattern compatibility', () => {
    it.each([
      ['literal provider prefix', 'myco_[A-Za-z0-9]{24}', 'myco_AbCdEfGhIjKlMnOpQrStUvWx'],
      ['metacharacters inside char class', '[(a+)]+', '(a+)'],
      ['bounded repetition', 'tok_[a-f0-9]{16,32}', 'tok_0123456789abcdef0123'],
      ['anchors and escaped chars', '^API_KEY=custom\\.[A-Za-z0-9_-]{12,64}$', 'API_KEY=custom.AbCdEf123456'],
      ['non-capturing group', '(?:dev|prod)_key_[0-9]{12}', 'prod_key_987654321012'],
      ['named capturing group', '(?<k>svc_[a-z0-9]{16})', 'svc_k9m2p7q4r8v1n3w5'],
      ['disjoint quantified alternation', '(?:ab|cd)+', 'abcdab'],
    ])('accepts and matches %s', (_label, pattern, sample) => {
      const re = compileSafeCustomRegex(pattern, 'i');
      expect(re.global).toBe(true);
      expect(re.test(sample)).toBe(true);
    });
  });

  describe('Execution integrity and public entry-point enforcement', () => {
    it('bounds match iterations and safely advances past zero-length matches', () => {
      const manyChars = 'x'.repeat(MAX_CUSTOM_MATCHES_PER_CHUNK + 200);
      const matches = detectGenericSecrets([manyChars], false, [
        { name: 'ZeroLenAndMany', pattern: 'x?' },
      ]);
      expect(matches.length).toBeLessThanOrEqual(MAX_CUSTOM_MATCHES_PER_CHUNK);
      expect(matches.length).toBeGreaterThan(0);
    });

    it('rejects unsafe customRules and allowlistPatterns at ScanEngine entry even on empty repos', async () => {
      const root = makeRepo('st-m1321-empty-');
      const engine = new ScanEngine(createDefaultScannerRegistry());

      const badCustomReport = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        secretConfig: {
          customRules: [{ name: 'BadReDoS', pattern: '(a|a)+' }],
        },
      });
      expect(badCustomReport.overallStatus).toBe('failed');
      expect(badCustomReport.scanners[0].status).toBe('failed');

      const badAllowlistReport = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        secretConfig: {
          allowlistPatterns: ['([a-z]+)+'],
        },
      });
      expect(badAllowlistReport.overallStatus).toBe('failed');
      expect(badAllowlistReport.scanners[0].status).toBe('failed');
    });

    it('produces deterministic findings and redacts custom-matched secrets across repeated scans', async () => {
      const root = makeRepo('st-m1321-det-');
      const fakeTok = ['myco_', 'K9mP2xQ8vL4nR7wZ1jF5hC3b'].join('');
      fs.writeFileSync(path.join(root, 'a.ts'), `export const k1 = "${fakeTok}";\n`);
      fs.writeFileSync(path.join(root, 'b.ts'), `export const k2 = "${fakeTok}";\n`);

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const customRules = [{ name: 'MyCoToken', pattern: '(myco_[A-Za-z0-9]{24})' }];
      const r1 = await engine.run({ root, scanners: ['secrets'], offline: true, secretConfig: { customRules } });
      const r2 = await engine.run({ root, scanners: ['secrets'], offline: true, secretConfig: { customRules } });

      expect(r1.findings).toHaveLength(2);
      expect(r2.findings).toHaveLength(2);
      expect(r1.findings.map((f) => f.fingerprint)).toEqual(r2.findings.map((f) => f.fingerprint));
      for (const f of r1.findings) {
        expect(f.redactedEvidence).not.toContain(fakeTok);
        expect(f.redactedEvidence).toContain('[REDACTED]');
      }
    });

    it('validates and executes 50 valid custom rules on 32 KB synthetic input within bounded time', () => {
      const rules = Array.from({ length: 50 }, (_, idx) => ({
        name: `CustomRule${idx}`,
        pattern: `custom${idx}_[A-Za-z0-9]{20,40}`,
      }));
      const line = `${'harmless_text_segment_'.repeat(1400)} custom12_AbCdEfGhIjKlMnOpQrStUvWx`;

      const t0 = performance.now();
      const matches = detectGenericSecrets([line], false, rules);
      const elapsedMs = performance.now() - t0;

      expect(matches.some((m) => m.title === 'CustomRule12')).toBe(true);
      expect(elapsedMs).toBeLessThan(5000);
    });
  });
});
