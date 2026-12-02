const path = require('node:path');
const fs = require('node:fs');
const { controls, files, records } = require('../../benchmarks/feedback/fixtures-v1');

describe('M14 external-feedback synthetic regression corpus', () => {
  test('records all supplied RF1 and RF2 observations with stable unique IDs and future milestones', () => {
    expect(records).toHaveLength(28);
    expect(new Set(records.map((row: unknown[]) => row[0])).size).toBe(records.length);
    for (const [id, category, file, observation, expected, severity, milestone] of records as unknown[][]) {
      expect(String(id)).toMatch(/^RF[12]-\d{2}$/);
      expect(['secrets', 'environment', 'sast', 'dependencies', 'risk']).toContain(category);
      expect(files[String(file)]).toBeTruthy();
      expect(String(observation).length).toBeGreaterThan(20);
      expect(String(expected).length).toBeGreaterThan(20);
      expect(String(severity)).toBeTruthy();
      expect(String(milestone)).toMatch(/M15|M16|M17|M18|M19|Roadmap/);
      expect(path.isAbsolute(String(file))).toBe(false);
    }
  });

  test('provides both positive and negative synthetic controls for each scanner family', () => {
    for (const scanner of ['secrets', 'sast', 'environment', 'dependencies']) {
      const members = Object.keys(controls).filter((file: string) => file.startsWith(`controls/${scanner}/`));
      expect(members).toHaveLength(2);
      expect(members.some((file: string) => file.includes('/positive'))).toBe(true);
      expect(members.some((file: string) => file.includes('/negative'))).toBe(true);
    }
  });

  test('contains no target application execution step and marks Python SAST scope explicitly', () => {
    const unsupportedPython = (records as unknown[][]).filter(row => ['RF2-06', 'RF2-08', 'RF2-09', 'RF2-10', 'RF2-11', 'RF2-12', 'RF2-13', 'RF2-14'].includes(String(row[0])));
    expect(unsupportedPython).toHaveLength(8);
    expect(unsupportedPython.every(row => row[1] === 'sast')).toBe(true);
  });

  test('stores sanitized published-versus-development evidence with honest Python coverage', () => {
    const resultPath = path.resolve(__dirname, '../../benchmarks/feedback/results/regression-v1-final3.json');
    const result = JSON.parse(fs.readFileSync(resultPath, 'utf8'));
    expect(result.feedback).toHaveLength(28);
    expect(result.artifacts).toMatchObject({ publishedVersion: '1.2.1', developmentVersion: '1.2.1' });
    expect(result.artifacts.publishedTarballSha512).toMatch(/^sha512-/);
    expect(result.security).toMatchObject({ targetCodeExecuted: false, fixtureSourceUploaded: false, onlineAdvisoryLookup: false });
    expect(JSON.stringify(result)).not.toMatch(/SYNTHETIC0000000000000000000000000000000000|synthetic-test-password-not-valid|C:\\\\Users|C:\\\\securetrail/);
    expect(result.feedback.find((row: { id: string }) => row.id === 'RF2-05')).toMatchObject({
      status: 'FIXED IN CURRENT SOURCE',
      focusedPythonCoverage: {
        published: { coverage: { eligibleFiles: 0, analyzedFiles: 0, isComplete: true } },
        development: { coverage: { eligibleFiles: 1, analyzedFiles: 1, isComplete: true } },
      },
    });
    expect(result.feedback.find((row: { id: string }) => row.id === 'RF2-06')?.status).toBe('UNSUPPORTED');
  });
});
