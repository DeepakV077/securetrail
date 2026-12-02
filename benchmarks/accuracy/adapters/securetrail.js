'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const SAST_CATEGORY = {
  'SAST-001': 'sql-injection', 'SAST-002': 'nosql-injection', 'SAST-003': 'command-injection',
  'SAST-004': 'dynamic-code-execution', 'SAST-005': 'dynamic-code-execution',
  'SAST-006': 'cross-site-scripting', 'SAST-007': 'cross-site-scripting', 'SAST-008': 'cross-site-scripting',
  'SAST-009': 'unsafe-redirect', 'SAST-010': 'server-side-request-forgery', 'SAST-011': 'path-traversal',
  'SAST-012': 'unsafe-deserialization', 'SAST-013': 'weak-cryptography', 'SAST-014': 'insecure-randomness',
  'SAST-015': 'insecure-security-configuration', 'SAST-016': 'insecure-security-configuration',
};
const DEPENDENCY_CATEGORY = {
  'DEP-001': 'known-vulnerability', 'DEP-002': 'known-vulnerability', 'DEP-003': 'known-vulnerability',
  'DEP-004': 'known-vulnerability', 'DEP-005': 'known-vulnerability', 'DEP-006': 'remediation-availability',
  'DEP-007': 'missing-lockfile', 'DEP-008': 'malformed-lockfile', 'DEP-009': 'unresolved-version',
  'DEP-010': 'deprecated-dependency', 'DEP-011': 'known-vulnerability', 'DEP-012': 'license-policy',
  'DEP-013': 'version-conflict', 'DEP-014': 'missing-integrity',
};
const ENV_CATEGORY = Object.fromEntries(Array.from({ length: 25 }, (_, index) => {
  const number = String(index + 1).padStart(3, '0');
  return [`ENV-${number}`, `env-${number}`];
}));

function stableHash(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function createSnapshotProvider(snapshot, observe, scenario) {
  const index = new Map();
  for (const row of snapshot.records || []) {
    const key = `${row.ecosystem.toLowerCase()}:${row.packageName.toLowerCase()}@${row.version}`;
    const values = index.get(key) || [];
    values.push(row.advisory);
    index.set(key, values);
  }
  return {
    name: `pinned-snapshot:${snapshot.snapshotVersion}`,
    async lookupBatch(queries, options = {}) {
      if (options.abortSignal?.aborted) return {
        status: 'failed', advisoriesByPackage: new Map(), diagnostics: ['BENCHMARK_CANCELLED'], unverifiedPackages: [],
      };
      const advisoriesByPackage = new Map();
      for (const query of queries) {
        const key = `${query.ecosystem.toLowerCase()}:${query.name.toLowerCase()}@${query.version}`;
        const advisories = index.get(key);
        if (advisories?.length) advisoriesByPackage.set(key, advisories);
      }
      if (typeof observe === 'function') observe({ queryCount: queries.length, matchedPackageCount: advisoriesByPackage.size });
      const partial = scenario?.advisoryResponse === 'partial';
      return {
        status: partial ? 'partial' : 'success',
        advisoriesByPackage,
        diagnostics: partial ? ['BENCHMARK_PARTIAL_ADVISORY_SNAPSHOT'] : [],
        unverifiedPackages: [],
      };
    },
  };
}

function createSecureTrailAdapter(options = {}) {
  const root = path.resolve(options.repositoryRoot || path.join(__dirname, '..', '..', '..'));
  const snapshot = options.advisorySnapshot || JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'advisory-snapshot', 'v1.json'), 'utf8'));
  const rules = { sast: SAST_CATEGORY, dependencies: DEPENDENCY_CATEGORY, environment: ENV_CATEGORY };
  const ruleSetVersion = `sha256:${stableHash({ rules, secretCategory: 'credential-exposure', snapshot: snapshot.snapshotVersion })}`;
  return {
    id: 'securetrail',
    name: 'SecureTrail',
    version: require(path.join(root, 'dist', 'core', 'version.js')).SECURETRAIL_VERSION,
    ruleSetVersion,
    capabilities: ['secrets', 'sast', 'dependencies', 'environment'],
    configuration: { offline: true, mode: 'pinned-advisory-snapshot', snapshotVersion: snapshot.snapshotVersion },
    supportsScenario: scenario => scenario.capability === 'supported',
    async runScenario(scenario, context) {
      const { createDefaultScannerRegistry } = require(path.join(root, 'dist', 'core', 'engine', 'defaultRegistry.js'));
      const { ScanEngine } = require(path.join(root, 'dist', 'core', 'engine', 'scanEngine.js'));
      const { DependencyScanner } = require(path.join(root, 'dist', 'scanners', 'dependencies', 'scanner.js'));
      const registry = createDefaultScannerRegistry();
      registry.unregister('dependencies');
      registry.register(new DependencyScanner({ enabled: true, vulnerabilityLookup: true, offline: true }, createSnapshotProvider(snapshot, options.onLookup, scenario)));
      const report = await new ScanEngine(registry).run({
        root: context.root,
        scanners: [scenario.scanner],
        offline: true,
        ignoreProjectConfig: true,
        gitHistory: false,
        risk: false,
        sastConfig: { enabled: true },
        dependenciesConfig: { enabled: true, vulnerabilityLookup: true, offline: true },
      });
      const execution = report.scanners.find(result => result.scannerId === scenario.scanner);
      if (!execution) return { status: 'failed', reason: 'SCANNER_NOT_REGISTERED', findings: [] };
      if (typeof options.observeExecution === 'function') options.observeExecution({
        scenarioId: scenario.id,
        scannerStatus: execution.status,
        diagnosticCodes: execution.diagnostics.map(diagnostic => diagnostic.code).filter(code => typeof code === 'string'),
        eligibleFiles: execution.coverage?.eligibleFiles ?? null,
        analyzedFiles: execution.coverage?.analyzedFiles ?? null,
      });
      const status = execution.status === 'success' ? 'completed'
        : execution.status === 'partial' ? 'incomplete'
          : execution.status === 'cancelled' || execution.status === 'timedOut' ? 'incomplete' : 'failed';
      const advisoriesById = new Map();
      for (const row of snapshot.records || []) advisoriesById.set(row.advisory.id.toLowerCase(), row.advisory.aliases || []);
      const findings = report.findings.filter(finding => finding.scanner === scenario.scanner).map(finding => {
        const category = scenario.scanner === 'secrets' ? 'credential-exposure'
          : rules[scenario.scanner]?.[finding.ruleId];
        if (!category) throw new Error('UNMAPPED_RULE_ID');
        const advisoryId = typeof finding.metadata?.advisoryId === 'string' ? finding.metadata.advisoryId : null;
        return {
          scanner: scenario.scanner,
          category,
          location: {
            file: finding.location.file,
            startLine: finding.location.startLine,
            ...(Number.isInteger(finding.location.startColumn)
              ? { startColumn: Math.max(1, finding.location.startColumn + 1) }
              : {}),
          },
          ...(advisoryId ? { advisoryIds: [advisoryId, ...(advisoriesById.get(advisoryId.toLowerCase()) || [])] } : {}),
        };
      });
      const incompleteReason = status === 'incomplete'
        ? execution.diagnostics.map(diagnostic => diagnostic.code).find(code => /^[A-Z0-9_-]{1,80}$/.test(code || '')) || 'SCANNER_COVERAGE_INCOMPLETE'
        : undefined;
      return { status, findings, ...(incompleteReason ? { reason: incompleteReason } : {}) };
    },
  };
}

module.exports = { createSecureTrailAdapter, createSnapshotProvider, stableHash };
