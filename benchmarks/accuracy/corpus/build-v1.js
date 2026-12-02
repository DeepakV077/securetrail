'use strict';

const fs = require('node:fs');
const path = require('node:path');
const secrets = require('./secrets');
const sast = require('./sast');
const dependencies = require('./dependencies');
const environment = require('./environment');
const { validateManifest } = require('../evaluator');

function build() {
  const dep = dependencies.build();
  const manifest = {
    manifestVersion: 1,
    corpusVersion: '1.0.0',
    advisorySnapshotVersion: 'synthetic-osv-2026-12-01-v1',
    scenarios: [
      ...secrets.build(),
      ...sast.build(),
      ...dep.scenarios,
      ...environment.build(),
    ],
  };
  dep.advisorySnapshot.snapshotVersion = manifest.advisorySnapshotVersion;
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'manifest-v1.schema.json'), 'utf8'));
  const validation = validateManifest(manifest, schema);
  if (validation.scenarioCount !== 200) throw new Error(`Expected 200 scenarios, got ${validation.scenarioCount}`);
  const expectedCounts = { secrets: 60, sast: 60, dependencies: 40, environment: 40 };
  const categoryCounts = Object.fromEntries(Object.entries(expectedCounts).map(([category]) => [
    category, manifest.scenarios.filter(scenario => scenario.scanner === category).length,
  ]));
  for (const [category, expected] of Object.entries(expectedCounts)) {
    if (categoryCounts[category] !== expected) throw new Error(`Expected ${expected} ${category} scenarios`);
  }
  const splitCounts = Object.fromEntries(['development', 'held-out'].map(split => [
    split, manifest.scenarios.filter(scenario => scenario.split === split).length,
  ]));
  if (splitCounts.development !== 160 || splitCounts['held-out'] !== 40) {
    throw new Error(`Unexpected development/held-out split: ${JSON.stringify(splitCounts)}`);
  }
  return { manifest, advisorySnapshot: dep.advisorySnapshot, categoryCounts, splitCounts };
}

function writeNew(target, contents) {
  fs.writeFileSync(target, `${JSON.stringify(contents, null, 2)}\n`, { flag: 'wx' });
}

if (require.main === module) {
  const [manifestPath, advisoryPath] = process.argv.slice(2);
  if (!manifestPath || !advisoryPath) {
    process.stderr.write('Usage: node benchmarks/accuracy/corpus/build-v1.js <new-manifest.json> <new-advisory-snapshot.json>\n');
    process.exitCode = 2;
  } else {
    try {
      const built = build();
      writeNew(manifestPath, built.manifest);
      writeNew(advisoryPath, built.advisorySnapshot);
      process.stdout.write(`${JSON.stringify({ ...built.categoryCounts, ...built.splitCounts })}\n`);
    } catch {
      process.stderr.write('CORPUS_BUILD_ERROR: manifest validation or exclusive output failed\n');
      process.exitCode = 2;
    }
  }
}

module.exports = { build };
