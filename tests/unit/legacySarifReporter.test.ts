// tests/unit/legacySarifReporter.test.ts
import { generateSarifReport } from '../../src/reporter/sarifReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { AnalysisResult } from '../../src/types';

function makeFixture(projectRoot: string, filePrefix: string): AnalysisResult {
  const sep = filePrefix.includes('\\') ? '\\' : '/';
  return {
    framework: 'node',
    projectRoot,
    healthy: [],
    dead: [
      {
        key: 'DEAD_API_KEY',
        value: 'unused',
        file: `${projectRoot}${sep}.env`,
        line: 3,
      },
    ],
    missing: [
      {
        key: 'DATABASE_URL',
        file: `${projectRoot}${sep}src${sep}config${sep}db.ts`,
        line: 12,
        column: 14,
        isDynamic: false,
        accessPattern: 'process.env.DATABASE_URL',
      },
    ],
    dynamic: [],
    warnings: [
      {
        key: 'NEXT_PUBLIC_SECRET',
        severity: 'error',
        message: 'Sensitive key exposed to client bundle',
        file: `${projectRoot}${sep}src${sep}app.tsx`,
        line: 7,
      },
    ],
    empty: [],
    duplicates: [],
    exampleMismatches: [],
    securityIssues: [],
    allDeclared: [],
    allUsages: [],
  };
}

describe('Legacy SARIF 2.1.0 Reporter Remediation', () => {
  test('passes validateSarif210Structure with deterministic securetrail/v1, no primaryLocationLineHash, and no unresolved uriBaseId', () => {
    const winFixture = makeFixture('C:\\Users\\dev\\my-repo', 'C:\\Users\\dev\\my-repo');
    const sarif = generateSarifReport(winFixture) as {
      version: string;
      runs: Array<{
        originalUriBaseIds?: unknown;
        results: Array<{
          ruleId: string;
          level: string;
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string; uriBaseId?: string } } }>;
          partialFingerprints: Record<string, string>;
        }>;
      }>;
    };

    expect(sarif.version).toBe('2.1.0');
    expect(validateSarif210Structure(sarif)).toEqual({ valid: true, errors: [] });
    expect(sarif.runs[0].originalUriBaseIds).toBeUndefined();

    const serialized = JSON.stringify(sarif);
    expect(serialized).not.toContain('C:\\Users\\dev');
    expect(serialized).not.toContain('file://');

    const results = sarif.runs[0].results;
    expect(results).toHaveLength(3);
    expect(results.map((r) => r.ruleId)).toEqual(['securetrail001', 'securetrail002', 'securetrail003']);
    expect(results.map((r) => r.level)).toEqual(['warning', 'error', 'error']);

    for (const r of results) {
      const loc = r.locations[0].physicalLocation.artifactLocation;
      expect(loc.uri).not.toContain('\\');
      expect(loc.uriBaseId).toBeUndefined();
      expect(r.partialFingerprints.primaryLocationLineHash).toBeUndefined();
      expect(r.partialFingerprints['securetrail/v1']).toMatch(/^[a-f0-9]{64}$/);
    }

    expect(results[1].locations[0].physicalLocation.artifactLocation.uri).toBe('src/config/db.ts');
  });

  test('produces identical securetrail/v1 fingerprints across repeated runs and across Windows/POSIX roots', () => {
    const winSarif1 = generateSarifReport(makeFixture('C:\\work\\app', 'C:\\work\\app')) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };
    const winSarif2 = generateSarifReport(makeFixture('C:\\work\\app', 'C:\\work\\app')) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };
    const posixSarif = generateSarifReport(makeFixture('/home/runner/app', '/home/runner/app')) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };

    const fps1 = winSarif1.runs[0].results.map((r) => r.partialFingerprints['securetrail/v1']);
    const fps2 = winSarif2.runs[0].results.map((r) => r.partialFingerprints['securetrail/v1']);
    const fpsPosix = posixSarif.runs[0].results.map((r) => r.partialFingerprints['securetrail/v1']);

    expect(fps1).toEqual(fps2);
    expect(fps1).toEqual(fpsPosix);
    expect(new Set(fps1).size).toBe(3);
  });

  test('distinguishes findings with different keys or lines', () => {
    const a = makeFixture('/repo', '/repo');
    const b = makeFixture('/repo', '/repo');
    b.missing[0].key = 'OTHER_VAR';

    const sarifA = generateSarifReport(a) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };
    const sarifB = generateSarifReport(b) as {
      runs: Array<{ results: Array<{ partialFingerprints: Record<string, string> }> }>;
    };

    expect(sarifA.runs[0].results[1].partialFingerprints['securetrail/v1']).not.toBe(
      sarifB.runs[0].results[1].partialFingerprints['securetrail/v1']
    );
  });
});
