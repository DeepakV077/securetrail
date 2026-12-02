'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { runAdapter } = require('./runner');
const { evaluateBenchmark, renderMarkdown, validateManifest } = require('./evaluator');
const { sanitizeConfiguration } = require('./adapters/contract');
const { createSecureTrailAdapter } = require('./adapters/securetrail');
const { createLocalCompetitorAdapters } = require('./adapters/localCompetitors');

function writeNew(target, content) {
  fs.writeFileSync(target, content, { flag: 'wx', mode: 0o600 });
}

async function runAndEvaluate(adapter, manifest, manifestBytes, outBase, executionMeta) {
  const scenarios = await runAdapter(adapter, manifest);
  const resultPayload = {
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
      ...executionMeta,
    },
    scenarios,
  };
  const report = evaluateBenchmark(manifest, resultPayload.adapter, scenarios);
  report.manifestSha256 = createHash('sha256').update(manifestBytes).digest('hex');
  report.execution = {
    operatingSystem: resultPayload.execution.operatingSystem,
    runtime: resultPayload.execution.runtime,
    command: resultPayload.execution.command,
    configuration: sanitizeConfiguration(resultPayload.execution.configuration || {}),
    advisorySnapshot: resultPayload.execution.advisorySnapshot || null,
  };
  writeNew(`${outBase}-results.json`, `${JSON.stringify(resultPayload, null, 2)}\n`);
  writeNew(`${outBase}-report.json`, `${JSON.stringify(report, null, 2)}\n`);
  writeNew(`${outBase}-report.md`, renderMarkdown(report));
  return report;
}

async function main(argv) {
  const mode = argv[0] || 'all';
  const reportsDir = path.join(__dirname, 'reports');
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, 'schema', 'manifest-v1.schema.json'), 'utf8'));
  const competitors = createLocalCompetitorAdapters();

  const v1Bytes = fs.readFileSync(path.join(__dirname, 'manifest', 'v1.json'));
  const v1Manifest = JSON.parse(v1Bytes.toString('utf8'));
  validateManifest(v1Manifest, schema);

  const authBytes = fs.readFileSync(path.join(__dirname, 'manifest', 'authentic-deps-v1.json'));
  const authManifest = JSON.parse(authBytes.toString('utf8'));
  validateManifest(authManifest, schema);
  const authSnapshot = JSON.parse(fs.readFileSync(path.join(__dirname, 'advisory-snapshot', 'authentic-osv-v1.json'), 'utf8'));
  const supplementVersion = mode === 'secret-supplement-v1.1' ? 'v1.1' : 'v1';
  const secretSupplementBytes = fs.readFileSync(path.join(__dirname, 'manifest', `secrets-format-supplement-${supplementVersion}.json`));
  const secretSupplement = JSON.parse(secretSupplementBytes.toString('utf8'));
  validateManifest(secretSupplement, schema);

  const summary = {};

  if (mode === 'secret-supplement' || mode === 'secret-supplement-v1.1') {
    const supplementTag = mode === 'secret-supplement-v1.1' ? 'v1.1' : 'v1';
    const securetrail = createSecureTrailAdapter();
    summary.securetrailSecrets = (await runAndEvaluate(securetrail, secretSupplement, secretSupplementBytes, path.join(reportsDir, `securetrail-secrets-format-supplement-${supplementTag}`), {
      command: `node benchmarks/accuracy/run-competitors.js secret-supplement${supplementTag === 'v1.1' ? '-v1.1' : ''}`,
      configuration: { offline: true, mode: 'secret-format-supplement', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
    summary.gitleaksSecrets = (await runAndEvaluate(competitors.gitleaks, secretSupplement, secretSupplementBytes, path.join(reportsDir, `gitleaks-secrets-format-supplement-${supplementTag}`), {
      command: `node benchmarks/accuracy/run-competitors.js secret-supplement${supplementTag === 'v1.1' ? '-v1.1' : ''}`,
      configuration: { offline: true, mode: 'dir-bundled-defaults', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
    summary.trivySecrets = (await runAndEvaluate(competitors.trivySecrets, secretSupplement, secretSupplementBytes, path.join(reportsDir, `trivy-secrets-format-supplement-${supplementTag}`), {
      command: `node benchmarks/accuracy/run-competitors.js secret-supplement${supplementTag === 'v1.1' ? '-v1.1' : ''}`,
      configuration: { offline: true, mode: 'fs-secret-offline', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
  }

  if (mode === 'all' || mode === 'secrets') {
    const secManifest = { ...v1Manifest, scenarios: v1Manifest.scenarios.filter(s => s.scanner === 'secrets') };
    const secBytes = Buffer.from(`${JSON.stringify(secManifest, null, 2)}\n`, 'utf8');
    summary.gitleaksSecrets = (await runAndEvaluate(competitors.gitleaks, secManifest, secBytes, path.join(reportsDir, 'gitleaks-v1-secrets'), {
      command: 'node benchmarks/accuracy/run-competitors.js secrets',
      configuration: { offline: true, mode: 'dir-bundled-defaults', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
    summary.trivySecrets = (await runAndEvaluate(competitors.trivySecrets, secManifest, secBytes, path.join(reportsDir, 'trivy-v1-secrets'), {
      command: 'node benchmarks/accuracy/run-competitors.js secrets',
      configuration: { offline: true, mode: 'fs-secret-offline', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
  }

  if (mode === 'all' || mode === 'sast') {
    const sastManifest = { ...v1Manifest, scenarios: v1Manifest.scenarios.filter(s => s.scanner === 'sast') };
    const sastBytes = Buffer.from(`${JSON.stringify(sastManifest, null, 2)}\n`, 'utf8');
    summary.semgrepSast = (await runAndEvaluate(competitors.semgrepCe, sastManifest, sastBytes, path.join(reportsDir, 'semgrep-v1-sast'), {
      command: 'node benchmarks/accuracy/run-competitors.js sast',
      configuration: { offline: true, mode: 'local-njsscan-rules', split: 'all' },
      advisorySnapshot: null,
    })).aggregate;
  }

  if (mode === 'all' || mode === 'deps' || mode === 'osv') {
    if (mode !== 'osv') {
      const stDeps = createSecureTrailAdapter({ advisorySnapshot: authSnapshot });
      summary.securetrailAuthDeps = (await runAndEvaluate(stDeps, authManifest, authBytes, path.join(reportsDir, 'securetrail-authentic-deps'), {
        command: 'node benchmarks/accuracy/run-competitors.js deps',
        configuration: { offline: true, mode: 'pinned-advisory-snapshot', snapshotVersion: authSnapshot.snapshotVersion, split: 'all' },
        advisorySnapshot: authSnapshot.snapshotVersion,
      })).aggregate;
      summary.trivyAuthDeps = (await runAndEvaluate(competitors.trivyDeps, authManifest, authBytes, path.join(reportsDir, 'trivy-authentic-deps'), {
        command: 'node benchmarks/accuracy/run-competitors.js deps',
        configuration: { offline: true, mode: 'fs-vuln-offline', databaseSnapshot: 'trivy-db:2@2026-12-02', split: 'all' },
        advisorySnapshot: 'trivy-db:2@2026-12-02',
      })).aggregate;
    }
    summary.osvScannerAuthDeps = (await runAndEvaluate(competitors.osvScanner, authManifest, authBytes, path.join(reportsDir, 'osv-scanner-authentic-deps'), {
      command: 'node benchmarks/accuracy/run-competitors.js deps',
      configuration: { offline: true, mode: 'source-offline-zip', databaseSnapshot: 'osv-scalibr-2026-12-02', split: 'all' },
      advisorySnapshot: 'osv-scalibr-2026-12-02',
    })).aggregate;
  }

  console.log(JSON.stringify(summary, null, 2));
}

main(process.argv.slice(2)).catch(error => {
  console.error(error?.code || error?.message || 'COMPETITOR_RUN_FAILED');
  process.exitCode = 2;
});
