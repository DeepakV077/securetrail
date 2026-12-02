#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { runAdapter } = require('./runner');
const { createSecureTrailAdapter } = require('./adapters/securetrail');

async function main(argv) {
  const outputPath = argv[0] && path.resolve(argv[0]);
  const manifestPath = path.resolve(argv[1] || path.join(__dirname, 'manifest', 'v1.json'));
  if (!outputPath) throw new Error('Usage: node benchmarks/accuracy/run-securetrail.js <results-output.json> [manifest.json]');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const adapter = createSecureTrailAdapter();
  const scenarios = await runAdapter(adapter, manifest);
  const result = {
    adapter: {
      id: adapter.id,
      name: adapter.name,
      version: adapter.version,
      ruleSetVersion: adapter.ruleSetVersion,
      capabilities: adapter.capabilities,
      configuration: adapter.configuration,
    },
    execution: {
      operatingSystem: process.platform,
      runtime: process.version,
      command: `node benchmarks/accuracy/run-securetrail.js ${path.basename(outputPath)}`,
      configuration: { offline: true, concurrency: 1, split: 'all' },
      advisorySnapshot: manifest.advisorySnapshotVersion || null,
    },
    scenarios,
  };
  fs.writeFileSync(outputPath, `${JSON.stringify(result, null, 2)}\n`, { flag: 'wx', mode: 0o600 });
}

main(process.argv.slice(2)).catch(() => {
  process.stderr.write('SECURETRAIL_ADAPTER_RUN_FAILED\n');
  process.exitCode = 2;
});
