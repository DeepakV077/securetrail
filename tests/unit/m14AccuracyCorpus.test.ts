const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { build } = require('../../benchmarks/accuracy/corpus/build-v1');
const { validateManifest } = require('../../benchmarks/accuracy/evaluator');

const accuracyRoot = path.resolve(__dirname, '../../benchmarks/accuracy');
const manifestBytes = fs.readFileSync(path.join(accuracyRoot, 'manifest/v1.json'));
const snapshotBytes = fs.readFileSync(path.join(accuracyRoot, 'advisory-snapshot/v1.json'));
const manifest = JSON.parse(manifestBytes.toString('utf8'));
const snapshot = JSON.parse(snapshotBytes.toString('utf8'));
const lock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/v1.lock.json'), 'utf8'));
const schema = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'schema/manifest-v1.schema.json'), 'utf8'));

type CorpusFixture = { path: string; content: string };
type CorpusScenario = {
  id: string; scanner: string; split: string; capability: string;
  dependencyScope?: string;
  expectedFindings: Array<{ file: string; line: number }>;
  evaluationCategory: string;
  expectedAbsenceOfFindings: string | null;
  groundTruthExplanation: string; severityRationale: string;
  fixtures: CorpusFixture[];
};
type AdvisoryRecord = { ecosystem: string; advisory: { affectedRanges: unknown[]; aliases: unknown[] } };
export {};

describe('M14 frozen accuracy corpus', () => {
  test('validates the versioned 200-scenario category and split composition', () => {
    expect(validateManifest(manifest, schema).scenarioCount).toBe(200);
    expect(manifest.scenarios).toHaveLength(200);
    for (const [category, expected] of Object.entries({ secrets: 60, sast: 60, dependencies: 40, environment: 40 })) {
      const scenarios = (manifest.scenarios as CorpusScenario[]).filter(scenario => scenario.scanner === category);
      expect(scenarios).toHaveLength(expected);
      expect(scenarios.some(scenario => scenario.expectedFindings.length > 0)).toBe(true);
      expect(scenarios.some(scenario => scenario.capability === 'supported' && scenario.expectedFindings.length === 0)).toBe(true);
      expect(scenarios.filter(scenario => scenario.split === 'held-out')).toHaveLength(expected / 5);
    }
    expect((manifest.scenarios as CorpusScenario[]).filter(scenario => scenario.split === 'development')).toHaveLength(160);
    expect((manifest.scenarios as CorpusScenario[]).filter(scenario => scenario.split === 'held-out')).toHaveLength(40);
  });

  test('every expected location points to a fixture line and has independent rationale', () => {
    for (const scenario of manifest.scenarios as CorpusScenario[]) {
      expect(scenario.groundTruthExplanation.length).toBeGreaterThan(30);
      expect(scenario.evaluationCategory.length).toBeGreaterThan(0);
      expect(scenario.severityRationale.length).toBeGreaterThan(20);
      if (scenario.expectedFindings.length === 0) expect(scenario.expectedAbsenceOfFindings?.length || 0).toBeGreaterThan(20);
      for (const expected of scenario.expectedFindings) {
        const fixture = scenario.fixtures.find(file => file.path === expected.file);
        expect(fixture).toBeDefined();
        expect(fixture?.content.split(/\r?\n/).length || 0).toBeGreaterThanOrEqual(expected.line);
      }
    }
  });

  test('manifest and advisory snapshot match the frozen hashes and deterministic author source', () => {
    expect(createHash('sha256').update(manifestBytes).digest('hex')).toBe(lock.manifestSha256);
    expect(createHash('sha256').update(snapshotBytes).digest('hex')).toBe(lock.advisorySnapshotSha256);
    const generated = build();
    expect(generated.manifest).toEqual(manifest);
    expect(generated.advisorySnapshot).toEqual(snapshot);
    expect(snapshot.snapshotVersion).toBe(manifest.advisorySnapshotVersion);
  });

  test('the dependency snapshot includes vulnerable and patched boundary examples without network access', () => {
    const records = snapshot.records;
    expect(records.length).toBeGreaterThanOrEqual(20);
    expect(records.some((record: AdvisoryRecord) => record.ecosystem === 'npm')).toBe(true);
    expect(records.some((record: AdvisoryRecord) => record.ecosystem === 'pypi')).toBe(true);
    expect(records.some((record: AdvisoryRecord) => record.ecosystem === 'go')).toBe(true);
    expect(records.every((record: AdvisoryRecord) => record.advisory.affectedRanges.length > 0 && record.advisory.aliases.length > 0)).toBe(true);
  });

  test('secret corpus labels include actual Git tracked and ignored fixture states', () => {
    const scenarios = manifest.scenarios as Array<{ id: string; fixtures: Array<{ vcsStatus?: string }> }>;
    expect(scenarios.find(scenario => scenario.id === 'sec-test-fixture-secret')?.fixtures[0].vcsStatus).toBe('tracked');
    expect(scenarios.find(scenario => scenario.id === 'sec-dotenv-production-secret')?.fixtures[0].vcsStatus).toBe('ignored');
  });

  test('SAST corpus includes a cross-module import flow as a multi-file scenario', () => {
    const scenarios = manifest.scenarios as Array<{ id: string; fixtures: Array<{ path: string; content: string }> }>;
    const crossModule = scenarios.find(scenario => scenario.id === 'sast-sql-injection-cross-module-flow');
    expect(crossModule?.fixtures.map(fixture => fixture.path).sort()).toEqual(['src/sink.ts', 'src/source.ts']);
    expect(crossModule?.fixtures.find(fixture => fixture.path === 'src/source.ts')?.content).toContain('req.params.id');
  });

  test('dependency corpus distinguishes direct and transitive npm edges', () => {
    const scenarios = manifest.scenarios as Array<{ id: string; dependencyScope?: string; advisoryResponse?: string; expectedFindings: Array<{ file: string; line: number }>; fixtures: CorpusFixture[] }>;
    const transitive = scenarios.find(scenario => scenario.id === 'dep-npm-vuln-transitive');
    const packageJson = JSON.parse(transitive?.fixtures.find(file => file.path === 'package.json')?.content || '{}');
    const lock = JSON.parse(transitive?.fixtures.find(file => file.path === 'package-lock.json')?.content || '{}');
    expect(transitive?.dependencyScope).toBe('transitive');
    expect(packageJson.dependencies).toEqual({ 'fixture-parent': '1.0.0' });
    expect(lock.packages['node_modules/fixture-parent'].dependencies).toEqual({ 'fixture-bravo': '2.1.0' });
    expect(scenarios.find(scenario => scenario.id === 'dep-npm-vuln-direct')?.dependencyScope).toBe('direct');
    const workspace = scenarios.find(scenario => scenario.id === 'dep-npm-vuln-workspace');
    expect(workspace?.fixtures.some(file => file.path === 'packages/app/package.json')).toBe(true);
    expect(workspace?.expectedFindings[0]).toMatchObject({ file: 'packages/app/package.json', line: 1 });
    expect(scenarios.find(scenario => scenario.id === 'dep-pypi-advisory-partial-response')?.advisoryResponse).toBe('partial');
    expect(snapshot.records.filter((record: { packageName: string; version: string }) => record.packageName === 'fixture-hotel' && record.version === '1.7.0')).toHaveLength(2);
  });

  test('reconciles the 200 scenarios against preserved raw SecureTrail results without altering manifest labels', () => {
    const { evaluateBenchmark } = require('../../benchmarks/accuracy/evaluator');
    const rawResults = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'reports/securetrail-v1-final2-results.json'), 'utf8'));
    const report = evaluateBenchmark(manifest, rawResults.adapter, rawResults.scenarios);
    expect(report.aggregate).toMatchObject({
      totalScenarios: 200,
      supportedScenarios: 191,
      unsupportedScenarios: 9,
      completedScenarios: 179,
      completedPositiveScenarios: 111,
      expectedFindingsCompleted: 112,
      negativeScenariosCompleted: 68,
      negativeScenariosWithFalsePositive: 4,
      incompleteScenarios: 12,
      failedScenarios: 0,
      unavailableScenarios: 0,
      truePositives: 66,
      falsePositives: 8,
      falseNegatives: 46,
      trueNegatives: 64,
      incompleteTruePositives: 2,
      incompleteFalsePositives: 2,
      rawTruePositives: 68,
      rawFalsePositives: 10,
      outOfScopeFindings: 84,
    });
    expect(report.bySplit.development.totalScenarios + report.bySplit['held-out'].totalScenarios).toBe(200);
  });

  test('validates the separate high-entropy credential calibration supplement and content lock', () => {
    const supplementPath = path.join(accuracyRoot, 'manifest/secrets-format-supplement-v1.1.json');
    const supplementBytes = fs.readFileSync(supplementPath);
    const supplement = JSON.parse(supplementBytes.toString('utf8'));
    const supplementLock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/secrets-format-supplement-v1.1.lock.json'), 'utf8'));
    expect(validateManifest(supplement, schema).scenarioCount).toBe(16);
    expect(supplement.corpusVersion).toBe('1.1.0');
    expect(supplementLock.manifestSha256).toBe(createHash('sha256').update(supplementBytes).digest('hex'));
    expect(supplement.scenarios.filter((scenario: CorpusScenario) => scenario.expectedFindings.length > 0)).toHaveLength(8);
    expect(supplement.scenarios.filter((scenario: CorpusScenario) => scenario.expectedFindings.length === 0)).toHaveLength(8);
    for (const scenario of supplement.scenarios as CorpusScenario[]) {
      const expected = scenario.expectedFindings[0];
      if (expected) {
        const fixture = scenario.fixtures.find(item => item.path === expected.file);
        expect(fixture?.content.split('\n')[expected.line - 1]).toBeTruthy();
      } else {
        expect(scenario.expectedAbsenceOfFindings?.length).toBeGreaterThan(20);
      }
    }
    // The frozen 200-scenario manifest remains unchanged.
    expect(createHash('sha256').update(manifestBytes).digest('hex')).toBe(lock.manifestSha256);
  });

  test('validates the authentic OSV dependency corpus and source-archive checksum provenance', () => {
    const { build: buildAuthentic } = require('../../benchmarks/accuracy/corpus/build-authentic-deps');
    const authManifestBytes = fs.readFileSync(path.join(accuracyRoot, 'manifest/authentic-deps-v1.json'));
    const authSnapshotBytes = fs.readFileSync(path.join(accuracyRoot, 'advisory-snapshot/authentic-osv-v1.json'));
    const authManifest = JSON.parse(authManifestBytes.toString('utf8'));
    const authSnapshot = JSON.parse(authSnapshotBytes.toString('utf8'));
    const authLock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/authentic-deps-v1.lock.json'), 'utf8'));

    expect(validateManifest(authManifest, schema).scenarioCount).toBe(20);
    expect(createHash('sha256').update(authManifestBytes).digest('hex')).toBe(authLock.manifestSha256);
    expect(createHash('sha256').update(authSnapshotBytes).digest('hex')).toBe(authLock.advisorySnapshotSha256);
    expect(authSnapshot.license).toBe('CC-BY-4.0');
    expect(authSnapshot.records).toHaveLength(9);
    expect(buildAuthentic().manifest).toEqual(authManifest);
  });

  test('protects all hash-locked benchmark manifests and advisory snapshots from Git text normalization', () => {
    const { execFileSync } = require('node:child_process');
    const repoRoot = path.resolve(__dirname, '../..');
    const gitattributes = fs.readFileSync(path.join(repoRoot, '.gitattributes'), 'utf8');
    expect(gitattributes).toContain('schemas/vendor/sarif-schema-2.1.0.json -text');
    expect(gitattributes).toContain('benchmarks/accuracy/manifest/*.json -text');
    expect(gitattributes).toContain('benchmarks/accuracy/advisory-snapshot/*.json -text');

    const v1SuppLock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/secrets-format-supplement-v1.lock.json'), 'utf8'));
    const v11SuppLock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/secrets-format-supplement-v1.1.lock.json'), 'utf8'));
    const authLock = JSON.parse(fs.readFileSync(path.join(accuracyRoot, 'manifest/authentic-deps-v1.lock.json'), 'utf8'));

    const lockedArtifacts: Array<[string, string]> = [
      ['benchmarks/accuracy/manifest/v1.json', lock.manifestSha256],
      ['benchmarks/accuracy/advisory-snapshot/v1.json', lock.advisorySnapshotSha256],
      ['benchmarks/accuracy/manifest/authentic-deps-v1.json', authLock.manifestSha256],
      ['benchmarks/accuracy/advisory-snapshot/authentic-osv-v1.json', authLock.advisorySnapshotSha256],
      ['benchmarks/accuracy/manifest/secrets-format-supplement-v1.json', v1SuppLock.manifestSha256],
      ['benchmarks/accuracy/manifest/secrets-format-supplement-v1.1.json', v11SuppLock.manifestSha256],
    ];

    for (const [relativePath, expectedSha256] of lockedArtifacts) {
      const actualSha256 = createHash('sha256').update(fs.readFileSync(path.join(repoRoot, relativePath))).digest('hex');
      expect(actualSha256).toBe(expectedSha256);
    }

    if (fs.existsSync(path.join(repoRoot, '.git'))) {
      const attrOutput = execFileSync(
        'git',
        ['check-attr', 'text', '--', ...lockedArtifacts.map(([relativePath]) => relativePath)],
        { cwd: repoRoot, encoding: 'utf8', windowsHide: true }
      );
      for (const [relativePath] of lockedArtifacts) {
        expect(attrOutput).toContain(`${relativePath}: text: unset`);
      }
    }
  });
});
