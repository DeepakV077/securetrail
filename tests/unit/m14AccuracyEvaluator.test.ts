const fs = require('node:fs');
const path = require('node:path');
const {
  evaluateBenchmark,
  findingIdentity,
  metrics,
  normalizeFile,
  renderMarkdown,
  validateManifest,
} = require('../../benchmarks/accuracy/evaluator');
const { sanitizeConfiguration } = require('../../benchmarks/accuracy/adapters/contract');

const schema = JSON.parse(fs.readFileSync(path.resolve(__dirname,
  '../../benchmarks/accuracy/schema/manifest-v1.schema.json'), 'utf8'));
export {};

function scenario(overrides: Record<string, unknown> = {}) {
  return {
    id: 'secret-positive', split: 'development', scanner: 'secrets', language: 'javascript', framework: null,
    vulnerability: 'synthetic provider credential assignment',
    evaluationCategory: 'credential-exposure',
    expectedFindings: [{ category: 'credential-exposure', file: 'src/app.js', line: 2, column: 7 }],
    expectedAbsenceOfFindings: null,
    severityRationale: 'Credential compromise can permit unauthorized access to the provider account.',
    groundTruthExplanation: 'The assignment contains a synthetic credential with a provider-specific prefix and a non-placeholder suffix.',
    capability: 'supported',
    fixtures: [{ path: 'src/app.js', content: 'const key = "synthetic";\nconst apiKey = "synthetic-test-value";\n' }],
    ...overrides,
  };
}

function manifest(scenarios: ReturnType<typeof scenario>[]) {
  return { manifestVersion: 1, corpusVersion: '1.0.0', scenarios };
}

describe('M14 one-to-one accuracy evaluator', () => {
  test('validates versioned manifests and rejects duplicate scenario and fixture identities', () => {
    expect(validateManifest(manifest([scenario()]), schema).scenarioCount).toBe(1);
    expect(() => validateManifest(manifest([scenario(), scenario()]), schema)).toThrow(/Duplicate scenario id/);
    expect(() => validateManifest(manifest([scenario({ fixtures: [
      { path: 'src/../src/app.js', content: 'one' }, { path: 'src/app.js', content: 'two' },
    ] })]), schema)).toThrow(/Duplicate fixture path/);
    expect(() => validateManifest(manifest([scenario({ capability: 'unsupported' })]), schema))
      .toThrow(/unsupportedReason/);
    expect(() => validateManifest(manifest([scenario({ expectedFindings: [{ category: 'another-capability', file: 'src/app.js', line: 2 }] })]), schema))
      .toThrow(/outside evaluation scope/);
  });

  test('equal finding counts at incorrect locations produce a false positive and false negative', () => {
    const report = evaluateBenchmark(manifest([scenario()]), { name: 'fixture-adapter', version: '1' }, [{
      scenarioId: 'secret-positive', status: 'completed',
      findings: [{ scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 3, startColumn: 7 } }],
    }]);
    expect(report.aggregate).toMatchObject({ truePositives: 0, falsePositives: 1, falseNegatives: 1, precision: 0, recall: 0, f1: 0 });
  });

  test('reports other scanner capabilities separately from the scoped accuracy denominator', () => {
    const report = evaluateBenchmark(manifest([scenario()]), { name: 'scoped-adapter' }, [{
      scenarioId: 'secret-positive', status: 'completed', findings: [
        { scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 2, startColumn: 7 } },
        { scanner: 'secrets', category: 'other-security-capability', location: { file: 'src/app.js', startLine: 1 } },
      ],
    }]);
    expect(report.aggregate).toMatchObject({ truePositives: 1, falsePositives: 0, falseNegatives: 0, outOfScopeFindings: 1 });
  });

  test('one-to-one matching does not let duplicate findings inflate true positives', () => {
    const finding = { scanner: 'secrets', category: 'credential-exposure', location: { file: 'src\\app.js', startLine: 2, startColumn: 7 } };
    const report = evaluateBenchmark(manifest([scenario()]), { name: 'fixture-adapter' }, [{
      scenarioId: 'secret-positive', status: 'completed', findings: [finding, finding],
    }]);
    expect(report.aggregate).toMatchObject({ truePositives: 1, falsePositives: 1, falseNegatives: 0 });
  });

  test('line-level labels match optional tool columns without discarding line identity', () => {
    const noColumn = scenario({ expectedFindings: [{ category: 'credential-exposure', file: 'src/app.js', line: 2 }] });
    const report = evaluateBenchmark(manifest([noColumn]), { name: 'line-adapter' }, [{
      scenarioId: noColumn.id, status: 'completed', findings: [{
        scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 2, startColumn: 19 },
      }],
    }]);
    expect(report.aggregate).toMatchObject({ truePositives: 1, falsePositives: 0, falseNegatives: 0 });
  });

  test('scores true negatives only for completed labelled-absence scenarios', () => {
    const negative = scenario({
      id: 'secret-negative', vulnerability: 'public project identifier',
      evaluationCategory: 'credential-exposure',
      expectedFindings: [],
      expectedAbsenceOfFindings: 'This value is intentionally public and cannot authenticate to a service.',
      groundTruthExplanation: 'The source contains a public project identifier with no credential-bearing suffix or authentication use.',
    });
    const report = evaluateBenchmark(manifest([negative]), { name: 'fixture-adapter' }, [{
      scenarioId: negative.id, status: 'completed', findings: [],
    }]);
    expect(report.aggregate).toMatchObject({ trueNegatives: 1, falsePositiveRate: 0, falseNegativeRate: null });
  });

  test('keeps unsupported and incomplete execution out of false-negative scoring', () => {
    const supported = scenario();
    const unsupported = scenario({ id: 'unsupported-construction', capability: 'unsupported',
      unsupportedReason: 'Dynamic secret construction is outside this adapter capability.',
      groundTruthExplanation: 'Credential material is assembled from runtime fragments and is not statically present in the fixture.' });
    const report = evaluateBenchmark(manifest([supported, unsupported]), { name: 'limited-tool' }, [{
      scenarioId: supported.id, status: 'incomplete', findings: [], reason: 'Analysis budget reached',
    }]);
    expect(report.aggregate).toMatchObject({
      falseNegatives: 0, unsupportedScenarios: 1, incompleteScenarios: 1,
      supportedScenarioCoverage: 0, executionCompleteness: 0,
    });
    expect(JSON.stringify(report)).not.toContain('SyntheticOnly');
    expect(report.scenarios.find((row: { scenarioId: string; reason?: string }) => row.scenarioId === supported.id)?.reason)
      .toBe('ADAPTER_REASON_REDACTED');
  });

  test('keeps unavailable tool and advisory data visible without treating it as a completed negative', () => {
    const negative = scenario({ id: 'advisory-unavailable-negative', scanner: 'dependencies', expectedFindings: [],
      evaluationCategory: 'known-vulnerability',
      expectedAbsenceOfFindings: 'The pinned advisory fixture contains no advisory for this dependency version.' });
    const report = evaluateBenchmark(manifest([negative]), { name: 'offline-adapter' }, [{
      scenarioId: negative.id, status: 'unavailable', findings: [], reason: 'ADVISORY_SNAPSHOT_UNAVAILABLE',
    }]);
    expect(report.aggregate).toMatchObject({ unavailableScenarios: 1, completedScenarios: 0, trueNegatives: 0, falseNegatives: 0, executionCompleteness: 0 });
  });

  test('keeps zero-denominator metrics explicit and report rendering deterministic', () => {
    const empty = metrics([]);
    expect(empty).toMatchObject({ precision: null, recall: null, f1: null, falsePositiveRate: null, falseNegativeRate: null });
    const report = evaluateBenchmark(manifest([scenario()]), { name: 'fixture-adapter', version: '1.0' }, []);
    expect(renderMarkdown(report)).toBe(renderMarkdown(report));
    expect(findingIdentity({ scanner: 'secrets', category: 'credential-exposure', location: {
      file: '.\\src\\app.js', startLine: 2, startColumn: 7,
    } }, scenario())).toContain('src/app.js');
    expect(() => normalizeFile('../escape.js')).toThrow(/escapes/);
    expect(() => normalizeFile('C:\\absolute.js')).toThrow(/relative/);
  });

  test('rejects duplicate and unknown adapter result identities', () => {
    const duplicate = { scenarioId: 'secret-positive', status: 'completed', findings: [] };
    expect(() => evaluateBenchmark(manifest([scenario()]), { name: 'x' }, [duplicate, duplicate]))
      .toThrow(/Duplicate scenario result/);
    expect(() => evaluateBenchmark(manifest([scenario()]), { name: 'x' }, [{ ...duplicate, scenarioId: 'unknown' }]))
      .toThrow(/Unknown scenario result/);
  });

  test('refuses sensitive or machine-specific adapter configuration in published reports', () => {
    expect(() => sanitizeConfiguration({ token: 'SyntheticOnlySecret' })).toThrow(/sensitive key/);
    expect(() => sanitizeConfiguration({ mode: 'C:\\Users\\local\\repo' })).toThrow(/path/);
    expect(sanitizeConfiguration({ offline: true, split: 'development', snapshotVersion: 'fixture-v1' }))
      .toEqual({ offline: true, split: 'development', snapshotVersion: 'fixture-v1' });
  });

  test('separates findings from incomplete runs and reconciles multi-finding scenarios with zero-denominator splits', () => {
    const multi = scenario({
      id: 'multi-expected',
      expectedFindings: [
        { category: 'credential-exposure', file: 'src/app.js', line: 1, column: 7 },
        { category: 'credential-exposure', file: 'src/app.js', line: 2, column: 7 },
      ],
    });
    const partial = scenario({ id: 'partial-hit', split: 'held-out' });
    const partialFp = scenario({ id: 'partial-fp', split: 'held-out' });
    const report = evaluateBenchmark(manifest([multi, partial, partialFp]), { name: 'audit-adapter' }, [
      {
        scenarioId: multi.id,
        status: 'completed',
        findings: [{ scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 1, startColumn: 7 } }],
      },
      {
        scenarioId: partial.id,
        status: 'incomplete',
        findings: [{ scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 2, startColumn: 7 } }],
        reason: 'SCANNER_COVERAGE_INCOMPLETE',
      },
      {
        scenarioId: partialFp.id,
        status: 'incomplete',
        findings: [{ scanner: 'secrets', category: 'credential-exposure', location: { file: 'src/app.js', startLine: 9, startColumn: 1 } }],
        reason: 'SCANNER_COVERAGE_INCOMPLETE',
      },
    ]);
    expect(report.aggregate).toMatchObject({
      totalScenarios: 3,
      completedScenarios: 1,
      completedPositiveScenarios: 1,
      expectedFindingsCompleted: 2,
      incompleteScenarios: 2,
      truePositives: 1,
      falsePositives: 0,
      falseNegatives: 1,
      incompleteTruePositives: 1,
      incompleteFalsePositives: 1,
      rawTruePositives: 2,
      rawFalsePositives: 1,
      precision: 1,
      recall: 0.5,
    });
    expect(report.bySplit['held-out']).toMatchObject({
      completedScenarios: 0,
      incompleteScenarios: 2,
      precision: null,
      recall: null,
      f1: null,
      supportedScenarioCoverage: 0,
    });
  });

  test('matches advisory findings by canonical alias overlap without violating one-to-one matching', () => {
    const dep = scenario({
      id: 'dep-alias',
      scanner: 'dependencies',
      evaluationCategory: 'known-vulnerability',
      expectedFindings: [{ category: 'known-vulnerability', file: 'package-lock.json', line: 1, advisoryIds: ['CVE-2024-0001', 'GHSA-aaaa-bbbb-cccc'] }],
      fixtures: [{ path: 'package-lock.json', content: '{}\n' }],
    });
    const subsetHit = evaluateBenchmark(manifest([dep]), { name: 'trivy-like' }, [{
      scenarioId: dep.id,
      status: 'completed',
      findings: [
        { scanner: 'dependencies', category: 'known-vulnerability', location: { file: 'package-lock.json', startLine: 1 }, advisoryIds: ['cve-2024-0001'] },
        { scanner: 'dependencies', category: 'known-vulnerability', location: { file: 'package-lock.json', startLine: 1 }, advisoryIds: ['GHSA-aaaa-bbbb-cccc'] },
      ],
    }]);
    expect(subsetHit.aggregate).toMatchObject({ truePositives: 1, falsePositives: 1, falseNegatives: 0 });

    const disjointMiss = evaluateBenchmark(manifest([dep]), { name: 'wrong-advisory' }, [{
      scenarioId: dep.id,
      status: 'completed',
      findings: [
        { scanner: 'dependencies', category: 'known-vulnerability', location: { file: 'package-lock.json', startLine: 1 }, advisoryIds: ['CVE-2024-9999'] },
      ],
    }]);
    expect(disjointMiss.aggregate).toMatchObject({ truePositives: 0, falsePositives: 1, falseNegatives: 1 });
  });
});
