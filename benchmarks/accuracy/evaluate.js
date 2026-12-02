#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { evaluateBenchmark, renderMarkdown, validateManifest } = require('./evaluator');
const { sanitizeConfiguration, validateAdapterDescriptor } = require('./adapters/contract');

function main(argv) {
  const [manifestPath, resultsPath, jsonPath, markdownPath] = argv;
  if (!manifestPath || !resultsPath) {
    throw new Error('Usage: node benchmarks/accuracy/evaluate.js <manifest.json> <adapter-results.json> [report.json] [report.md]');
  }
  const manifestBytes = fs.readFileSync(manifestPath);
  const manifest = JSON.parse(manifestBytes.toString('utf8'));
  const schemaPath = path.join(__dirname, 'schema', 'manifest-v1.schema.json');
  validateManifest(manifest, JSON.parse(fs.readFileSync(schemaPath, 'utf8')));
  const results = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
  validateAdapterDescriptor(results.adapter);
  if (!Array.isArray(results.scenarios)) throw new Error('Adapter results must include a scenarios array');
  const report = evaluateBenchmark(manifest, results.adapter, results.scenarios);
  report.manifestSha256 = createHash('sha256').update(manifestBytes).digest('hex');
  report.execution = {
    operatingSystem: results.execution?.operatingSystem || process.platform,
    runtime: results.execution?.runtime || process.version,
    command: results.execution?.command || 'provided adapter results; see reproduction configuration',
    configuration: sanitizeConfiguration(results.execution?.configuration || {}),
    advisorySnapshot: results.execution?.advisorySnapshot || null,
  };
  const json = `${JSON.stringify(report, null, 2)}\n`;
  const markdown = renderMarkdown(report);
  if (jsonPath) fs.writeFileSync(jsonPath, json, { flag: 'wx' });
  else process.stdout.write(json);
  if (markdownPath) fs.writeFileSync(markdownPath, markdown, { flag: 'wx' });
}

try {
  main(process.argv.slice(2));
} catch (error) {
  const code = error && typeof error.code === 'string' ? error.code : 'BENCHMARK_ERROR';
  process.stderr.write(`${code}: benchmark evaluation failed\n`);
  process.exitCode = 2;
}
