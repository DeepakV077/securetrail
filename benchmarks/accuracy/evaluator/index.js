'use strict';

const path = require('node:path');
const Ajv = require('ajv');

const VALID_STATUSES = new Set(['completed', 'incomplete', 'failed', 'unsupported', 'unavailable']);

function safeReason(reason) {
  if (typeof reason !== 'string') return undefined;
  const value = reason.trim();
  return /^[A-Z0-9_-]{1,80}$/.test(value) ? value : 'ADAPTER_REASON_REDACTED';
}

function normalizeFile(file) {
  if (typeof file !== 'string' || file.length === 0 || file.includes('\0')) {
    throw new TypeError('Finding file identity must be a non-empty relative path');
  }
  const input = file.replace(/\\/g, '/');
  if (input.startsWith('/') || /^[a-z]:\//i.test(input)) {
    throw new TypeError('Finding file identity must be relative to the scenario fixture');
  }
  const normalized = path.posix.normalize(input).replace(/^\.\//, '');
  if (normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    throw new TypeError('Finding file identity escapes the scenario fixture');
  }
  return normalized;
}

function normalizeFinding(finding, scenario) {
  if (!finding || typeof finding !== 'object') throw new TypeError('Finding must be an object');
  const scanner = finding.scanner || scenario.scanner;
  const category = finding.category || finding.vulnerabilityCategory;
  const location = finding.location || finding;
  const file = normalizeFile(location.file || location.path);
  const line = location.startLine ?? location.line;
  const column = location.startColumn ?? location.column ?? null;
  if (scanner !== scenario.scanner || typeof category !== 'string' || !category.trim()) {
    throw new TypeError('Finding scanner and normalized vulnerability category are required');
  }
  if (!Number.isInteger(line) || line < 1 || (column !== null && (!Number.isInteger(column) || column < 1))) {
    throw new TypeError('Finding location must contain a positive line and optional positive column');
  }
  const advisoryIds = [...new Set((finding.advisoryIds || finding.advisories || [])
    .map(value => String(value).trim().toLowerCase()).filter(Boolean))].sort();
  return { scanner, category: category.trim().toLowerCase(), file, line, column, advisoryIds };
}

function findingIdentity(finding, scenario) {
  const normalized = normalizeFinding(finding, scenario);
  return JSON.stringify([
    scenario.id,
    normalized.scanner,
    normalized.category,
    normalized.file,
    normalized.line,
    normalized.column,
    normalized.advisoryIds,
  ]);
}

function matchesFinding(actual, expected, scenario) {
  const observed = normalizeFinding(actual, scenario);
  const label = normalizeFinding({ ...expected, scanner: scenario.scanner }, scenario);
  return observed.scanner === label.scanner &&
    observed.category === label.category &&
    observed.file === label.file &&
    observed.line === label.line &&
    (label.column === null || observed.column === label.column) &&
    (label.advisoryIds.length === 0 || label.advisoryIds.some(id => observed.advisoryIds.includes(id)));
}

function matchPreferenceScore(actual, expected, scenario) {
  const observed = normalizeFinding(actual, scenario);
  const label = normalizeFinding({ ...expected, scanner: scenario.scanner }, scenario);
  let score = 0;
  if (label.column !== null && observed.column === label.column) score += 4;
  if (label.advisoryIds.length > 0 && JSON.stringify(observed.advisoryIds) === JSON.stringify(label.advisoryIds)) score += 2;
  else if (label.advisoryIds.length > 0 && label.advisoryIds.some(id => observed.advisoryIds.includes(id))) score += 1;
  return score;
}

function validateManifest(manifest, schema) {
  const validate = new Ajv({ allErrors: true, strict: false }).compile(schema);
  if (!validate(manifest)) {
    const errors = (validate.errors || []).map(error => `${error.instancePath || '/'} ${error.message}`).join('; ');
    throw new Error(`Invalid accuracy manifest: ${errors}`);
  }
  const ids = new Set();
  for (const scenario of manifest.scenarios) {
    if (ids.has(scenario.id)) throw new Error(`Duplicate scenario id: ${scenario.id}`);
    ids.add(scenario.id);
    if (scenario.scanner === 'dependencies' && !['direct', 'transitive', 'inventory', 'unsupported'].includes(scenario.dependencyScope)) {
      throw new Error(`Dependency scenario must declare its dependency scope: ${scenario.id}`);
    }
    const fixturePaths = new Set();
    for (const fixture of scenario.fixtures) {
      const file = normalizeFile(fixture.path);
      if (fixturePaths.has(file)) throw new Error(`Duplicate fixture path in ${scenario.id}: ${file}`);
      fixturePaths.add(file);
    }
    const labels = new Set();
    for (const expected of scenario.expectedFindings) {
      if (expected.category !== scenario.evaluationCategory) {
        throw new Error(`Expected finding category is outside evaluation scope for ${scenario.id}`);
      }
      const identity = findingIdentity({ ...expected, scanner: scenario.scanner }, scenario);
      if (labels.has(identity)) throw new Error(`Duplicate expected finding identity in ${scenario.id}`);
      labels.add(identity);
    }
  }
  return { scenarioCount: manifest.scenarios.length, scenarioIds: [...ids].sort() };
}

function ratio(numerator, denominator) {
  return denominator === 0 ? null : numerator / denominator;
}

function metrics(rows) {
  const totals = {
    totalScenarios: 0,
    truePositives: 0,
    falsePositives: 0,
    falseNegatives: 0,
    trueNegatives: 0,
    incompleteTruePositives: 0,
    incompleteFalsePositives: 0,
    rawTruePositives: 0,
    rawFalsePositives: 0,
    supportedScenarios: 0,
    completedScenarios: 0,
    completedPositiveScenarios: 0,
    expectedFindingsSupported: 0,
    expectedFindingsCompleted: 0,
    incompleteScenarios: 0,
    failedScenarios: 0,
    unavailableScenarios: 0,
    unsupportedScenarios: 0,
    runnableScenarios: 0,
    negativeScenariosCompleted: 0,
    negativeScenariosWithFalsePositive: 0,
    outOfScopeFindings: 0,
  };
  for (const row of rows) {
    totals.totalScenarios++;
    if (row.capability !== 'supported') {
      totals.unsupportedScenarios++;
      continue;
    }
    totals.supportedScenarios++;
    totals.expectedFindingsSupported += row.expectedFindingCount;
    if (row.status === 'unsupported') {
      totals.unsupportedScenarios++;
      continue;
    }
    totals.runnableScenarios++;
    totals.rawTruePositives += row.truePositives;
    totals.rawFalsePositives += row.falsePositives;
    totals.outOfScopeFindings += row.outOfScopeFindingCount;
    if (row.status === 'failed') totals.failedScenarios++;
    else if (row.status === 'incomplete') totals.incompleteScenarios++;
    else if (row.status === 'unavailable') totals.unavailableScenarios++;
    else if (row.status === 'completed') totals.completedScenarios++;

    if (row.status === 'completed') {
      totals.truePositives += row.truePositives;
      totals.falsePositives += row.falsePositives;
      totals.falseNegatives += row.falseNegatives;
      if (row.expectedFindingCount === 0) {
        totals.negativeScenariosCompleted++;
        if (row.actualFindingCount === 0) totals.trueNegatives++;
        else totals.negativeScenariosWithFalsePositive++;
      } else {
        totals.completedPositiveScenarios++;
        totals.expectedFindingsCompleted += row.expectedFindingCount;
      }
    } else {
      totals.incompleteTruePositives += row.truePositives;
      totals.incompleteFalsePositives += row.falsePositives;
    }
  }
  const f1 = ratio(2 * totals.truePositives,
    2 * totals.truePositives + totals.falsePositives + totals.falseNegatives);
  return {
    ...totals,
    precision: ratio(totals.truePositives, totals.truePositives + totals.falsePositives),
    recall: ratio(totals.truePositives, totals.truePositives + totals.falseNegatives),
    f1,
    falsePositiveRate: ratio(totals.negativeScenariosWithFalsePositive, totals.negativeScenariosCompleted),
    falseNegativeRate: ratio(totals.falseNegatives, totals.truePositives + totals.falseNegatives),
    supportedScenarioCoverage: ratio(totals.completedScenarios, totals.supportedScenarios),
    executionCompleteness: ratio(totals.completedScenarios, totals.runnableScenarios),
  };
}

function evaluateBenchmark(manifest, adapter, caseResults) {
  const scenarios = new Map(manifest.scenarios.map(scenario => [scenario.id, scenario]));
  const results = new Map();
  for (const result of caseResults) {
    if (!scenarios.has(result.scenarioId)) throw new Error(`Unknown scenario result: ${result.scenarioId}`);
    if (results.has(result.scenarioId)) throw new Error(`Duplicate scenario result: ${result.scenarioId}`);
    if (!VALID_STATUSES.has(result.status)) throw new Error(`Invalid execution status for ${result.scenarioId}`);
    results.set(result.scenarioId, result);
  }

  const rows = manifest.scenarios.map(scenario => {
    const result = results.get(scenario.id) || { status: 'failed', findings: [], reason: 'No adapter result' };
    const normalizedActual = [...(result.findings || [])].map(finding => ({ finding, normalized: normalizeFinding(finding, scenario) }));
    const actual = normalizedActual.filter(item => item.normalized.category === scenario.evaluationCategory).map(item => item.finding).sort((left, right) =>
      findingIdentity(left, scenario).localeCompare(findingIdentity(right, scenario)));
    const expected = scenario.expectedFindings;
    const remaining = new Set(expected.map((_, index) => index));
    let truePositives = 0;
    let falsePositives = 0;
    const unexpectedIdentities = [];
    for (const observed of actual) {
      const candidates = [...remaining].filter(index => matchesFinding(observed, expected[index], scenario));
      const matchIndex = candidates.sort((left, right) =>
        matchPreferenceScore(observed, expected[right], scenario) - matchPreferenceScore(observed, expected[left], scenario) || left - right)[0];
      if (matchIndex !== undefined) {
        truePositives++;
        remaining.delete(matchIndex);
      } else {
        falsePositives++;
        unexpectedIdentities.push(findingIdentity(observed, scenario));
      }
    }
    const canScoreMissing = result.status === 'completed';
    return {
      scenarioId: scenario.id,
      split: scenario.split,
      scanner: scenario.scanner,
      capability: result.capability || scenario.capability,
      status: result.status,
      ...(safeReason(result.reason) ? { reason: safeReason(result.reason) } : {}),
      expectedFindingCount: expected.length,
      actualFindingCount: actual.length,
      outOfScopeFindingCount: normalizedActual.length - actual.length,
      truePositives,
      falsePositives,
      falseNegatives: canScoreMissing ? remaining.size : 0,
      missedIdentities: canScoreMissing ? [...remaining].map(index => findingIdentity({ ...expected[index], scanner: scenario.scanner }, scenario)) : [],
      unexpectedIdentities,
    };
  }).sort((a, b) => a.scenarioId.localeCompare(b.scenarioId));

  const categories = [...new Set(rows.map(row => row.scanner))].sort();
  const byCategory = Object.fromEntries(categories.map(category => [
    category,
    metrics(rows.filter(row => row.scanner === category)),
  ]));
  const splits = [...new Set(rows.map(row => row.split).filter(Boolean))].sort();
  const bySplit = Object.fromEntries(splits.map(split => [
    split,
    metrics(rows.filter(row => row.split === split)),
  ]));
  return {
    reportVersion: 1,
    corpusVersion: manifest.corpusVersion,
    adapter,
    aggregate: metrics(rows),
    byCategory,
    bySplit,
    scenarios: rows,
  };
}

function renderMarkdown(report) {
  const lines = [
    `# Accuracy benchmark: ${report.adapter.name}`,
    '',
    `Corpus version: ${report.corpusVersion}. Tool version: ${report.adapter.version || 'unreported'}. Rule set: ${report.adapter.ruleSetVersion || 'unreported'}.`,
    ...(report.manifestSha256 ? [`Manifest SHA-256: ${report.manifestSha256}.`] : []),
    ...(report.execution ? [`Environment: ${report.execution.operatingSystem || 'unreported'}, ${report.execution.runtime || 'unreported'}. Reproduction: \`${report.execution.command || 'not recorded'}\`.`] : []),
    '',
    '| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |',
    '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ];
  for (const [category, value] of Object.entries(report.byCategory)) {
    const pct = number => number === null ? 'n/a' : `${(number * 100).toFixed(1)}%`;
    lines.push(`| ${category} | ${value.truePositives} | ${value.falsePositives} | ${value.falseNegatives} | ${value.trueNegatives} | ${pct(value.precision)} | ${pct(value.recall)} | ${pct(value.f1)} | ${pct(value.supportedScenarioCoverage)} | ${pct(value.executionCompleteness)} |`);
  }
  lines.push(
    '',
    `Scenario totals: ${report.aggregate.totalScenarios} total (${report.aggregate.completedScenarios} completed = ${report.aggregate.completedPositiveScenarios} positive [${report.aggregate.expectedFindingsCompleted} expected findings] + ${report.aggregate.negativeScenariosCompleted} negative [${report.aggregate.trueNegatives} TN + ${report.aggregate.negativeScenariosWithFalsePositive} FP scenarios]; ${report.aggregate.incompleteScenarios} incomplete; ${report.aggregate.failedScenarios} failed; ${report.aggregate.unavailableScenarios} unavailable; ${report.aggregate.unsupportedScenarios} unsupported).`,
    `Partial findings from non-completed scenarios excluded from completed precision/recall/F1: ${report.aggregate.incompleteTruePositives} TP, ${report.aggregate.incompleteFalsePositives} FP.`,
    `Out-of-scope findings excluded from capability-specific accuracy counts: ${report.aggregate.outOfScopeFindings}.`,
    '',
    '## Incomplete, failed, unsupported, and unavailable scenarios',
    '',
  );
  const exceptional = report.scenarios.filter(row => row.status !== 'completed' || row.capability === 'unsupported');
  if (exceptional.length === 0) lines.push('None.');
  else for (const row of exceptional) lines.push(`- ${row.scenarioId}: ${row.capability}/${row.status}${row.reason ? ` — ${row.reason}` : ''}`);
  lines.push('', '## False-positive and false-negative identities', '');
  const errors = report.scenarios.filter(row => row.unexpectedIdentities.length || row.missedIdentities.length);
  if (errors.length === 0) lines.push('None.');
  else for (const row of errors) {
    if (row.unexpectedIdentities.length) lines.push(`- ${row.scenarioId} false positives: ${row.unexpectedIdentities.map(value => `\`${value}\``).join(', ')}`);
    if (row.missedIdentities.length) lines.push(`- ${row.scenarioId} false negatives: ${row.missedIdentities.map(value => `\`${value}\``).join(', ')}`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = { evaluateBenchmark, findingIdentity, matchesFinding, metrics, normalizeFile, normalizeFinding, renderMarkdown, safeReason, validateManifest };
