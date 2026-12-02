'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { validateManifest } = require('../evaluator');

function integrity() {
  return `sha512-${Buffer.from('authentic-fixture-lock-integrity').toString('base64')}`;
}

function build() {
  const snapshot = JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'advisory-snapshot', 'authentic-osv-v1.json'), 'utf8',
  ));
  const specs = [
    // [id, split, ecosystem, scope, file, vulnPkg, advisories, fixtures, explanation]
    ['auth-npm-ini-vuln', 'development', 'npm', 'direct', 'package-lock.json', 'ini@1.3.5', ['GHSA-qqgx-2p2h-9c37', 'CVE-2020-7788'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { ini: '1.3.5' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { ini: '1.3.5' } }, 'node_modules/ini': { version: '1.3.5', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'ini 1.3.5 is affected by CVE-2020-7788 / GHSA-qqgx-2p2h-9c37 (fixed in 1.3.6).'],
    ['auth-npm-ini-clean', 'development', 'npm', 'direct', 'package-lock.json', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { ini: '1.3.8' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { ini: '1.3.8' } }, 'node_modules/ini': { version: '1.3.8', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'ini 1.3.8 is past the 1.3.6 fix boundary with zero advisories in OSV and Trivy snapshots.'],
    ['auth-npm-path-parse-vuln', 'development', 'npm', 'direct', 'package-lock.json', 'path-parse@1.0.6', ['GHSA-hj48-42vr-x3v9', 'CVE-2021-23343'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { 'path-parse': '1.0.6' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 2, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { 'path-parse': '1.0.6' } }, 'node_modules/path-parse': { version: '1.0.6', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'path-parse 1.0.6 (lockfile v2) is affected by CVE-2021-23343 / GHSA-hj48-42vr-x3v9 (fixed in 1.0.7).'],
    ['auth-npm-path-parse-clean', 'development', 'npm', 'direct', 'package-lock.json', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { 'path-parse': '1.0.7' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 2, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { 'path-parse': '1.0.7' } }, 'node_modules/path-parse': { version: '1.0.7', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'path-parse 1.0.7 (lockfile v2) is the patched release for CVE-2021-23343.'],
    ['auth-npm-glob-parent-vuln', 'held-out', 'npm', 'direct', 'package-lock.json', 'glob-parent@5.1.1', ['GHSA-ww39-953v-wcq6', 'CVE-2020-28469'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { 'glob-parent': '5.1.1' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 1, dependencies: { 'glob-parent': { version: '5.1.1', resolved: 'https://registry.npmjs.org/glob-parent/-/glob-parent-5.1.1.tgz', integrity: integrity(), requires: {} } } }, null, 2) + '\n' },
    ], 'glob-parent 5.1.1 (lockfile v1) is affected by CVE-2020-28469 / GHSA-ww39-953v-wcq6 (fixed in 5.1.2).'],
    ['auth-npm-glob-parent-clean', 'development', 'npm', 'direct', 'package-lock.json', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { 'glob-parent': '5.1.2' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 1, dependencies: { 'glob-parent': { version: '5.1.2', resolved: 'https://registry.npmjs.org/glob-parent/-/glob-parent-5.1.2.tgz', integrity: integrity(), requires: {} } } }, null, 2) + '\n' },
    ], 'glob-parent 5.1.2 (lockfile v1) is the fixed release for CVE-2020-28469.'],
    ['auth-npm-minimist-transitive', 'development', 'npm', 'transitive', 'package-lock.json', 'minimist@1.2.5', ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { ms: '2.1.3' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { ms: '2.1.3' } }, 'node_modules/ms': { version: '2.1.3', integrity: integrity(), dependencies: { minimist: '1.2.5' } }, 'node_modules/minimist': { version: '1.2.5', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'Transitive minimist 1.2.5 under clean direct package ms 2.1.3 is affected by CVE-2021-44906 / GHSA-xvch-5gv4-984h.'],
    ['auth-npm-semver-dev', 'development', 'npm', 'direct', 'package-lock.json', 'semver@7.5.1', ['GHSA-c2qf-rxjj-qqgw', 'CVE-2022-25883'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', devDependencies: { semver: '7.5.1' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-app', version: '1.0.0', devDependencies: { semver: '7.5.1' } }, 'node_modules/semver': { version: '7.5.1', dev: true, integrity: integrity() } } }, null, 2) + '\n' },
    ], 'devDependency semver 7.5.1 is affected by CVE-2022-25883 / GHSA-c2qf-rxjj-qqgw (fixed in 7.5.2).'],
    ['auth-npm-semver-clean', 'development', 'npm', 'direct', 'package-lock.json', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { semver: '7.6.3' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-app', version: '1.0.0', dependencies: { semver: '7.6.3' } }, 'node_modules/semver': { version: '7.6.3', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'semver 7.6.3 has zero known advisories in OSV and Trivy snapshots.'],
    ['auth-npm-json5-workspace', 'held-out', 'npm', 'direct', 'package-lock.json', 'json5@1.0.1', ['GHSA-9c47-m6qq-7p4h', 'CVE-2022-46175'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-ws', version: '1.0.0', workspaces: ['packages/app'] }, null, 2) + '\n' },
      { path: 'packages/app/package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { json5: '1.0.1' } }, null, 2) + '\n' },
      { path: 'package-lock.json', content: JSON.stringify({ name: 'auth-ws', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'auth-ws', version: '1.0.0', workspaces: ['packages/app'] }, 'packages/app': { name: 'auth-app', version: '1.0.0', dependencies: { json5: '1.0.1' } }, 'node_modules/json5': { version: '1.0.1', integrity: integrity() } } }, null, 2) + '\n' },
    ], 'Workspace lockfile json5 1.0.1 is affected by CVE-2022-46175 / GHSA-9c47-m6qq-7p4h (fixed in 1.0.2).'],
    ['auth-yarn-minimist-vuln', 'development', 'npm', 'direct', 'yarn.lock', 'minimist@1.2.5', ['GHSA-xvch-5gv4-984h', 'CVE-2021-44906'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { minimist: '1.2.5' } }, null, 2) + '\n' },
      { path: 'yarn.lock', content: `# yarn lockfile v1\n\nminimist@1.2.5:\n  version "1.2.5"\n  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.5.tgz"\n  integrity ${integrity()}\n` },
    ], 'yarn.lock pinned minimist 1.2.5 is affected by CVE-2021-44906 / GHSA-xvch-5gv4-984h.'],
    ['auth-yarn-minimist-clean', 'development', 'npm', 'direct', 'yarn.lock', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', dependencies: { minimist: '1.2.8' } }, null, 2) + '\n' },
      { path: 'yarn.lock', content: `# yarn lockfile v1\n\nminimist@1.2.8:\n  version "1.2.8"\n  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.8.tgz"\n  integrity ${integrity()}\n` },
    ], 'yarn.lock pinned minimist 1.2.8 has zero known advisories.'],
    ['auth-pnpm-semver-vuln', 'development', 'npm', 'direct', 'pnpm-lock.yaml', 'semver@7.5.1', ['GHSA-c2qf-rxjj-qqgw', 'CVE-2022-25883'], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', packageManager: 'pnpm@9.0.0', dependencies: { semver: '7.5.1' } }, null, 2) + '\n' },
      { path: 'pnpm-lock.yaml', content: `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      semver:\n        specifier: 7.5.1\n        version: 7.5.1\npackages:\n  'semver@7.5.1':\n    resolution: {integrity: ${integrity()}}\n` },
    ], 'pnpm-lock.yaml v9 semver 7.5.1 is affected by CVE-2022-25883 / GHSA-c2qf-rxjj-qqgw.'],
    ['auth-pnpm-semver-clean', 'development', 'npm', 'direct', 'pnpm-lock.yaml', null, [], [
      { path: 'package.json', content: JSON.stringify({ name: 'auth-app', version: '1.0.0', packageManager: 'pnpm@9.0.0', dependencies: { semver: '7.6.3' } }, null, 2) + '\n' },
      { path: 'pnpm-lock.yaml', content: `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      semver:\n        specifier: 7.6.3\n        version: 7.6.3\npackages:\n  'semver@7.6.3':\n    resolution: {integrity: ${integrity()}}\n` },
    ], 'pnpm-lock.yaml v9 semver 7.6.3 has zero known advisories.'],
    ['auth-pypi-pyyaml-vuln', 'held-out', 'pypi', 'direct', 'requirements.txt', 'pyyaml@5.3.1', ['GHSA-8q59-q68h-6hv4', 'CVE-2020-14343', 'PYSEC-2021-142'], [
      { path: 'requirements.txt', content: 'pyyaml==5.3.1\n' },
    ], 'PyPI pyyaml 5.3.1 is affected by CVE-2020-14343 / GHSA-8q59-q68h-6hv4 (fixed in 5.4).'],
    ['auth-pypi-pyyaml-clean', 'development', 'pypi', 'direct', 'requirements.txt', null, [], [
      { path: 'requirements.txt', content: 'pyyaml==6.0.2\n' },
    ], 'PyPI pyyaml 6.0.2 has zero known advisories in OSV and Trivy snapshots.'],
    ['auth-pypi-requests-norm-vuln', 'development', 'pypi', 'direct', 'requirements.txt', 'Requests@2.32.4', ['GHSA-gc5v-m9x4-r6x2', 'CVE-2026-25645', 'PYSEC-2026-2275'], [
      { path: 'requirements.txt', content: 'Requests==2.32.4\n' },
    ], 'PyPI capitalized Requests 2.32.4 resolves to requests and is affected by CVE-2026-25645 / GHSA-gc5v-m9x4-r6x2 (fixed in 2.33.0).'],
    ['auth-pypi-requests-clean', 'development', 'pypi', 'direct', 'requirements.txt', null, [], [
      { path: 'requirements.txt', content: 'requests==2.33.0\n' },
    ], 'PyPI requests 2.33.0 is the fixed release for CVE-2026-25645 with zero known advisories.'],
    ['auth-go-yaml-v3-vuln', 'held-out', 'go', 'direct', 'go.mod', 'gopkg.in/yaml.v3@v3.0.0-20210107192922-496545a6307b', ['GO-2022-0603', 'GHSA-hp87-p4gw-j4gq', 'CVE-2022-28948'], [
      { path: 'go.mod', content: 'module example.invalid/authapp\n\ngo 1.20\n\nrequire gopkg.in/yaml.v3 v3.0.0-20210107192922-496545a6307b\n' },
    ], 'Go gopkg.in/yaml.v3 pseudo-version v3.0.0-20210107192922-496545a6307b is affected by GO-2022-0603 / CVE-2022-28948.'],
    ['auth-go-yaml-v3-clean', 'development', 'go', 'direct', 'go.mod', null, [], [
      { path: 'go.mod', content: 'module example.invalid/authapp\n\ngo 1.20\n\nrequire gopkg.in/yaml.v3 v3.0.1\n' },
    ], 'Go gopkg.in/yaml.v3 v3.0.1 is the fixed release for GO-2022-0603 with zero known advisories.'],
  ];

  const scenarios = specs.map(([id, split, eco, depScope, file, vulnPkg, advisories, fixtures, explanation]) => ({
    id,
    split,
    scanner: 'dependencies',
    language: eco === 'npm' ? 'javascript' : eco === 'pypi' ? 'python' : 'go',
    framework: null,
    vulnerability: 'known-vulnerability',
    evaluationCategory: 'known-vulnerability',
    dependencyScope: depScope,
    advisoryResponse: 'complete',
    expectedFindings: advisories.length > 0 ? [{ category: 'known-vulnerability', file, line: 1, advisoryIds: advisories }] : [],
    expectedAbsenceOfFindings: advisories.length === 0 ? `No advisory finding is expected: ${explanation}` : null,
    severityRationale: advisories.length > 0
      ? `High severity: ${explanation} Verified in authentic OSV and Trivy advisory snapshots.`
      : `Info severity: ${explanation} Verified clean against authentic OSV and Trivy snapshots.`,
    groundTruthExplanation: explanation,
    capability: 'supported',
    fixtures,
  }));

  const manifest = {
    manifestVersion: 1,
    corpusVersion: '1.0.0',
    advisorySnapshotVersion: snapshot.snapshotVersion,
    scenarios,
  };
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'manifest-v1.schema.json'), 'utf8'));
  const validation = validateManifest(manifest, schema);
  if (validation.scenarioCount !== 20) throw new Error(`Expected 20 authentic scenarios, got ${validation.scenarioCount}`);
  return { manifest, snapshot };
}

if (require.main === module) {
  const { manifest, snapshot } = build();
  const manifestPath = path.join(__dirname, '..', 'manifest', 'authentic-deps-v1.json');
  const lockPath = path.join(__dirname, '..', 'manifest', 'authentic-deps-v1.lock.json');
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;
  fs.writeFileSync(manifestPath, manifestText, { flag: 'wx' });
  const snapBytes = fs.readFileSync(path.join(__dirname, '..', 'advisory-snapshot', 'authentic-osv-v1.json'));
  const lock = {
    corpusVersion: manifest.corpusVersion,
    manifestSha256: createHash('sha256').update(Buffer.from(manifestText, 'utf8')).digest('hex'),
    advisorySnapshotVersion: snapshot.snapshotVersion,
    advisorySnapshotSha256: createHash('sha256').update(snapBytes).digest('hex'),
    sources: snapshot.sources,
    scenarioCounts: {
      dependencies: 20,
      development: 16,
      'held-out': 4,
      vulnerable: 11,
      clean: 9,
    },
  };
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`, { flag: 'wx' });
  console.log(JSON.stringify(lock, null, 2));
}

module.exports = { build };
