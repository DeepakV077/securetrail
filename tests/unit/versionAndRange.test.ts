// tests/unit/versionAndRange.test.ts
import { isVersionAffectedByAdvisory } from '../../src/scanners/dependencies/analyzers/versionRangeAnalyzer';
import { normalizeOsvAdvisory } from '../../src/scanners/dependencies/utils/advisoryNormalizer';
import {
  compareSemver,
  parseSemver,
  satisfiesNpmRange,
} from '../../src/scanners/dependencies/utils/versionUtils';

describe('SemVer, Advisory Normalizer & OSV Range Matching (Stage 3)', () => {
  test('compareSemver handles numeric, prerelease, and non-lexicographical ordering', () => {
    expect(compareSemver('1.10.0', '1.2.0')).toBe(1);
    expect(compareSemver('1.0.0-alpha.1', '1.0.0-alpha.beta')).toBe(-1);
    expect(compareSemver('1.0.0-beta', '1.0.0')).toBe(-1);
    expect(compareSemver('1.0.0+build1', '1.0.0+build2')).toBe(0);
    expect(parseSemver('not-a-version')).toBeNull();
    expect(compareSemver('bad', '1.0.0')).toBeNull();
  });

  test('satisfiesNpmRange evaluates caret, tilde, hyphen, x-range, and unions', () => {
    expect(satisfiesNpmRange('1.4.2', '^1.2.3')).toBe(true);
    expect(satisfiesNpmRange('2.0.0', '^1.2.3')).toBe(false);
    expect(satisfiesNpmRange('1.2.9', '~1.2.3')).toBe(true);
    expect(satisfiesNpmRange('1.3.0', '~1.2.3')).toBe(false);
    expect(satisfiesNpmRange('1.5.0', '1.0.0 - 2.0.0')).toBe(true);
    expect(satisfiesNpmRange('3.1.0', '^1.0.0 || ^3.0.0')).toBe(true);
    expect(satisfiesNpmRange('1.2.5', '1.2.x')).toBe(true);
  });

  test('normalizeOsvAdvisory deduplicates aliases, preserves missing severity, and filters unsafe URLs', () => {
    const norm = normalizeOsvAdvisory(
      {
        id: 'GHSA-1234-5678-9012',
        aliases: ['CVE-2024-0001', 'GHSA-1234-5678-9012', 'CVE-2024-0001'],
        summary: 'Prototype pollution',
        affected: [
          {
            package: { name: 'lodash', ecosystem: 'npm' },
            ranges: [
              {
                type: 'SEMVER',
                events: [{ introduced: '0' }, { fixed: '4.17.21' }],
              },
            ],
          },
        ],
        references: [
          { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-1234-5678-9012' },
          { type: 'WEB', url: 'javascript:alert(1)' },
        ],
      },
      'npm',
      'lodash'
    );

    expect(norm).not.toBeNull();
    expect(norm!.aliases).toEqual(['CVE-2024-0001']);
    expect(norm!.fixedVersions).toEqual(['4.17.21']);
    expect(norm!.severity).toBeUndefined(); // Never fabricated
    expect(norm!.references).toEqual(['https://github.com/advisories/GHSA-1234-5678-9012']);
    expect(normalizeOsvAdvisory({ bad: true }, 'npm', 'lodash')).toBeNull();
  });

  test('isVersionAffectedByAdvisory evaluates introduced, fixed, last_affected, limit, and multiple ranges', () => {
    const adv = normalizeOsvAdvisory(
      {
        id: 'GHSA-test-0001',
        affected: [
          {
            package: { name: 'pkg', ecosystem: 'npm' },
            ranges: [
              {
                type: 'SEMVER',
                events: [{ introduced: '1.0.0' }, { fixed: '1.2.0' }],
              },
              {
                type: 'SEMVER',
                events: [{ introduced: '2.0.0' }, { last_affected: '2.1.0' }],
              },
              {
                type: 'SEMVER',
                events: [{ introduced: '3.0.0' }, { limit: '3.2.0' }],
              },
            ],
          },
        ],
      },
      'npm',
      'pkg'
    )!;

    expect(isVersionAffectedByAdvisory('npm', '1.1.5', adv).affected).toBe(true);
    expect(isVersionAffectedByAdvisory('npm', '1.2.0', adv).affected).toBe(false);
    expect(isVersionAffectedByAdvisory('npm', '2.1.0', adv).affected).toBe(true);
    expect(isVersionAffectedByAdvisory('npm', '2.1.1', adv).affected).toBe(false);
    expect(isVersionAffectedByAdvisory('npm', '3.1.9', adv).affected).toBe(true);
    expect(isVersionAffectedByAdvisory('npm', '3.2.0', adv).affected).toBe(false);

    const invalidRes = isVersionAffectedByAdvisory('npm', 'not-semver', adv);
    expect(invalidRes.affected).toBe(false);
    expect(invalidRes.diagnostic).toContain('Invalid npm SemVer');
  });
});
