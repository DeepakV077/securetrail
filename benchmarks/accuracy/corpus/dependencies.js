'use strict';

const { createHash } = require('node:crypto');

const vulnerable = [
  ['npm-vuln-direct', 'npm-lock', 'npm', 'fixture-alpha', '1.0.0', '1.2.0'],
  ['npm-vuln-transitive', 'npm-lock', 'npm', 'fixture-bravo', '2.1.0', '2.3.0'],
  ['npm-vuln-workspace', 'npm-lock', 'npm', 'fixture-charlie', '3.0.0', '3.1.5'],
  ['npm-vuln-scoped', 'npm-lock', 'npm', '@fixture/delta', '1.4.0', '1.4.8'],
  ['npm-vuln-lock-v2', 'npm-lock-v2', 'npm', 'fixture-echo', '4.0.0', '4.2.0'],
  ['npm-vuln-lock-v1', 'npm-lock-v1', 'npm', 'fixture-foxtrot', '0.8.0', '0.9.1'],
  ['npm-vuln-dev-scope', 'npm-lock', 'npm', 'fixture-golf', '5.0.0', '5.0.4'],
  ['npm-vuln-duplicate-alias', 'npm-lock', 'npm', 'fixture-hotel', '1.7.0', '1.8.0'],
  ['pnpm-vuln-direct', 'pnpm', 'npm', 'fixture-india', '1.0.0', '1.1.0'],
  ['pnpm-vuln-peer', 'pnpm', 'npm', 'fixture-juliet', '2.0.0', '2.5.0'],
  ['pnpm-vuln-optional', 'pnpm', 'npm', 'fixture-kilo', '3.2.0', '3.3.0'],
  ['pnpm-vuln-v9', 'pnpm-v9', 'npm', 'fixture-lima', '1.2.0', '1.2.6'],
  ['yarn-vuln-classic', 'yarn', 'npm', 'fixture-mike', '1.0.0', '1.0.9'],
  ['yarn-vuln-berry', 'yarn-berry', 'npm', 'fixture-november', '2.0.0', '2.1.0'],
  ['yarn-vuln-duplicate', 'yarn', 'npm', 'fixture-oscar', '3.0.0', '3.4.0'],
  ['yarn-vuln-scoped', 'yarn', 'npm', '@fixture/papa', '0.7.0', '0.8.2'],
  ['pypi-vuln-pinned', 'requirements', 'pypi', 'fixture-quebec', '1.0.0', '1.3.0'],
  ['pypi-vuln-normalized-name', 'requirements', 'pypi', 'Fixture_Romeo', '2.0.0', '2.2.0'],
  ['pypi-advisory-partial-response', 'requirements', 'pypi', 'fixture-sierra', '3.0.0', '3.1.0'],
  ['go-vuln-module', 'go-mod', 'go', 'example.invalid/fixture/tango', 'v1.0.0', 'v1.2.0'],
  ['go-vuln-patched-range', 'go-mod', 'go', 'example.invalid/fixture/uniform', 'v2.0.0', 'v2.1.5'],
  ['go-vuln-major-version', 'go-mod', 'go', 'example.invalid/fixture/victor/v2', 'v2.0.0', 'v2.0.8'],
];

const patched = [
  ['npm-patched-release', 'npm-lock', 'npm', 'fixture-alpha', '1.2.0', '1.2.0'],
  ['npm-patched-boundary', 'npm-lock', 'npm', 'fixture-bravo', '2.3.0', '2.3.0'],
  ['npm-patched-workspace', 'npm-lock', 'npm', 'fixture-charlie', '3.1.5', '3.1.5'],
  ['npm-patched-lock-v2', 'npm-lock-v2', 'npm', '@fixture/delta', '1.4.8', '1.4.8'],
  ['npm-patched-lock-v1', 'npm-lock-v1', 'npm', 'fixture-echo', '4.2.0', '4.2.0'],
  ['npm-patched-dev-only', 'npm-lock', 'npm', 'fixture-golf', '5.0.4', '5.0.4'],
  ['npm-patched-alias', 'npm-lock', 'npm', 'fixture-hotel', '1.8.0', '1.8.0'],
  ['pnpm-patched-v6', 'pnpm', 'npm', 'fixture-india', '1.1.0', '1.1.0'],
  ['pnpm-patched-v9', 'pnpm-v9', 'npm', 'fixture-lima', '1.2.6', '1.2.6'],
  ['yarn-patched-classic', 'yarn', 'npm', 'fixture-mike', '1.0.9', '1.0.9'],
  ['yarn-patched-berry', 'yarn-berry', 'npm', 'fixture-november', '2.1.0', '2.1.0'],
  ['pypi-patched-release', 'requirements', 'pypi', 'fixture-quebec', '1.3.0', '1.3.0'],
  ['go-patched-release', 'go-mod', 'go', 'example.invalid/fixture/tango', 'v1.2.0', 'v1.2.0'],
];

const inventory = [
  ['npm-missing-lockfile', 'missing-lock', 'npm', 'fixture-missing', '1.0.0', 'missing-lockfile', 'A manifest without a lock cannot establish the installed version; this is a reproducibility gap, not a known advisory.'],
  ['npm-malformed-lockfile', 'malformed-lock', 'npm', 'fixture-malformed', '1.0.0', 'malformed-lockfile', 'Invalid lock JSON prevents resolved dependency inventory and must be reported as malformed.'],
  ['npm-unresolved-range', 'npm-lock', 'npm', 'fixture-unresolved', '^1.0.0', 'unresolved-version', 'A manifest range has no matching locked installation, so no installed version can be asserted.'],
  ['python-vcs-unsupported', 'requirements', 'pypi', 'fixture-vcs', 'git+https://example.invalid/project.git', 'unsupported', 'A VCS dependency does not identify an immutable package version and cannot be checked against this advisory snapshot.'],
  ['go-local-replace-unsupported', 'go-mod', 'go', 'example.invalid/fixture/local', '../local-module', 'unsupported', 'A local replacement has no registry version or stable advisory identity in this fixture.'],
];

function integrity() { return `sha512-${Buffer.from('synthetic-lock-integrity').toString('base64')}`; }

function filesFor(packageManager, ecosystem, name, version, mode, transitive = false, workspace = false) {
  if (mode === 'missing-lock') return [{ path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, null, 2) }];
  if (mode === 'malformed-lock') return [
    { path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, null, 2) },
    { path: 'package-lock.json', content: '{ this is not valid lock JSON\n' },
  ];
  if (mode === 'unsupported') {
    if (ecosystem === 'pypi') return [{ path: 'requirements.txt', content: `${name} @ git+https://example.invalid/project.git\n` }];
    return [{ path: 'go.mod', content: `module example.invalid/benchmark\n\ngo 1.20\n\nreplace ${name} => ${version}\n` }];
  }
  if (mode === 'unresolved-version') return [
    { path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, null, 2) },
    { path: 'package-lock.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'benchmark-app', version: '1.0.0', dependencies: {} } } }, null, 2) },
  ];
  if (ecosystem === 'pypi') return [{ path: 'requirements.txt', content: `${name}==${version}\n` }];
  if (ecosystem === 'go') return [{ path: 'go.mod', content: `module example.invalid/benchmark\n\ngo 1.20\n\nrequire ${name} ${version}\n` }];
  if (workspace && ecosystem === 'npm') {
    return [
      { path: 'package.json', content: JSON.stringify({ name: 'benchmark-workspace', version: '1.0.0', workspaces: ['packages/app'] }, null, 2) },
      { path: 'packages/app/package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, null, 2) },
      { path: 'package-lock.json', content: JSON.stringify({
        name: 'benchmark-workspace', version: '1.0.0', lockfileVersion: 3,
        packages: {
          '': { name: 'benchmark-workspace', version: '1.0.0', workspaces: ['packages/app'] },
          'packages/app': { name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } },
          [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: integrity() },
        },
      }, null, 2) },
    ];
  }
  if (packageManager.startsWith('pnpm')) {
    const lockVersion = packageManager === 'pnpm-v9' ? '9.0' : '6.0';
    const packageKey = packageManager === 'pnpm-v9' ? `${name}@${version}` : `/${name}/${version}`;
    return [
      { path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', packageManager: `pnpm@${lockVersion}`, dependencies: { [name]: version } }, null, 2) },
      { path: 'pnpm-lock.yaml', content: `lockfileVersion: '${lockVersion}'\nimporters:\n  .:\n    dependencies:\n      ${name}:\n        specifier: ${version}\n        version: ${version}\npackages:\n  '${packageKey}':\n    resolution: {integrity: ${integrity()}}\n` },
    ];
  }
  if (packageManager.startsWith('yarn')) {
    return [
      { path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, null, 2) },
      { path: 'yarn.lock', content: `# synthetic pinned lock fixture\n\n${name}@${version}:\n  version "${version}"\n  resolved "https://registry.npmjs.org/${name}/-/${name}-${version}.tgz"\n  integrity ${integrity()}\n` },
    ];
  }
  const lockVersion = packageManager === 'npm-lock-v1' ? 1 : packageManager === 'npm-lock-v2' ? 2 : 3;
  const packageEntry = lockVersion === 1
    ? { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: integrity(), requires: {} }
    : { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: integrity() };
  const lock = transitive && lockVersion !== 1
    ? {
      name: 'benchmark-app', version: '1.0.0', lockfileVersion: lockVersion,
      packages: {
        '': { name: 'benchmark-app', version: '1.0.0', dependencies: { 'fixture-parent': '1.0.0' } },
        'node_modules/fixture-parent': { version: '1.0.0', resolved: 'https://registry.npmjs.org/fixture-parent/-/fixture-parent-1.0.0.tgz', integrity: integrity(), dependencies: { [name]: version } },
        [`node_modules/${name}`]: packageEntry,
      },
    }
    : lockVersion === 1
    ? { name: 'benchmark-app', version: '1.0.0', lockfileVersion: 1, dependencies: { [name]: packageEntry } }
    : { name: 'benchmark-app', version: '1.0.0', lockfileVersion: lockVersion, packages: { '': { name: 'benchmark-app', version: '1.0.0', dependencies: { [name]: version } }, [`node_modules/${name}`]: packageEntry } };
  return [
    { path: 'package.json', content: JSON.stringify({ name: 'benchmark-app', version: '1.0.0', dependencies: transitive ? { 'fixture-parent': '1.0.0' } : { [name]: version } }, null, 2) },
    { path: 'package-lock.json', content: JSON.stringify(lock, null, 2) },
  ];
}

function build() {
  const scenarios = [];
  const snapshot = [];
  const rows = [
    ...vulnerable.map(row => ({ row, hasFinding: true })),
    ...patched.map(row => ({ row, hasFinding: false })),
    ...inventory.map(row => ({ row, hasFinding: row[5] === 'missing-lockfile' || row[5] === 'malformed-lockfile' || row[5] === 'unresolved-version', inventory: true })),
  ];
  for (let index = 0; index < rows.length; index++) {
    const { row, hasFinding, inventory: isInventory } = rows[index];
    const [id, packageManager, ecosystem, name, version, fixedOrKind, explanation] = row;
    const fixed = isInventory ? null : fixedOrKind;
    const category = isInventory ? fixedOrKind : 'known-vulnerability';
    const advisorySuffix = createHash('sha256').update(`${ecosystem}:${name.toLowerCase()}`).digest('hex').slice(0, 10).toUpperCase();
    const advisoryId = `OSV-SYNTH-${advisorySuffix}`;
    const alias = `GHSA-SYN-${advisorySuffix}`;
    const filePath = id.includes('workspace') ? 'packages/app/package.json'
      : fixedOrKind === 'missing-lockfile' ? 'package.json'
      : ecosystem === 'pypi' ? 'requirements.txt'
      : ecosystem === 'go' ? 'go.mod'
        : packageManager.startsWith('pnpm') ? 'pnpm-lock.yaml'
          : packageManager.startsWith('yarn') ? 'yarn.lock'
            : 'package-lock.json';
    const unsupported = fixedOrKind === 'unsupported';
    const hasExpectedFinding = hasFinding;
    const groundTruthExplanation = explanation || (hasFinding
      ? `The locked ${ecosystem} package ${name}@${version} is inside the pinned synthetic affected range.`
      : `The resolved ${ecosystem} package ${name}@${version} is at or beyond the pinned fixed boundary.`);
    const dependencyScope = isInventory ? (unsupported ? 'unsupported' : 'inventory') : (id.includes('transitive') ? 'transitive' : 'direct');
    const fixtureFiles = filesFor(packageManager, ecosystem, name, version, isInventory ? fixedOrKind : null, dependencyScope === 'transitive', id.includes('workspace'));
    const expectedFindings = hasExpectedFinding ? [{
      category,
      file: filePath,
      line: 1,
      ...(category === 'known-vulnerability' ? { advisoryIds: [advisoryId, alias] } : {}),
    }] : [];
    scenarios.push({
      id: `dep-${id}`,
      split: index % 5 === 0 ? 'held-out' : 'development',
      scanner: 'dependencies',
      language: ecosystem === 'npm' ? 'javascript' : ecosystem === 'pypi' ? 'python' : 'go',
      framework: null,
      vulnerability: category,
      evaluationCategory: category,
      dependencyScope,
      advisoryResponse: id.includes('partial-response') ? 'partial' : 'complete',
      expectedFindings,
      expectedAbsenceOfFindings: expectedFindings.length ? null : `No advisory finding is expected: ${groundTruthExplanation}`,
      severityRationale: category === 'known-vulnerability'
        ? `High severity: the pinned advisory marks ${name}@${version} as affected before ${fixed}; the fixture is synthetic and cannot install or contact a package registry.`
        : `Info severity: ${groundTruthExplanation} This label concerns inventory or resolution correctness, not exploitable code behavior.`,
      groundTruthExplanation,
      capability: unsupported ? 'unsupported' : 'supported',
      ...(unsupported ? { unsupportedReason: 'Mutable VCS or local-path dependency expression has no immutable package version for advisory matching.' } : {}),
      fixtures: fixtureFiles,
    });
    if (category === 'known-vulnerability') {
      const advisoryRecord = {
        ecosystem,
        packageName: name,
        version,
        advisory: {
          id: advisoryId,
          aliases: [alias],
          summary: `Synthetic benchmark advisory for ${name}`,
          ecosystem,
          packageName: name,
          affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }],
          affectedVersions: [],
          fixedVersions: [fixed],
          references: [],
          severity: { normalizedSeverity: 'high' },
        },
      };
      snapshot.push(advisoryRecord);
      if (id === 'npm-vuln-duplicate-alias') snapshot.push(JSON.parse(JSON.stringify(advisoryRecord)));
    }
  }
  if (scenarios.length !== 40 || vulnerable.length !== 22 || patched.length !== 13 || inventory.length !== 5) {
    throw new Error('Dependency corpus source composition changed');
  }
  return { scenarios, advisorySnapshot: { snapshotVersion: '1', records: snapshot } };
}

module.exports = { build };
