'use strict';

const path = require('node:path');

function relativeFile(root, candidate) {
  if (typeof candidate !== 'string' || !candidate.trim() || candidate.includes('\0')) throw new TypeError('INVALID_TOOL_PATH');
  const absolute = path.resolve(root, candidate);
  const relative = path.relative(path.resolve(root), absolute);
  if (!relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
    throw new TypeError('TOOL_PATH_OUTSIDE_FIXTURE');
  }
  return relative.split(path.sep).join('/');
}

function parseExternalOutput(tool, stdout, context) {
  let data;
  try { data = JSON.parse(stdout); } catch { throw new TypeError('INVALID_TOOL_JSON'); }
  const findings = [];
  const add = (category, file, line, column, advisoryIds = []) => {
    if (!Number.isInteger(line) || line < 1) throw new TypeError('INVALID_TOOL_LOCATION');
    findings.push({
      scanner: context.scanner,
      category,
      location: { file: relativeFile(context.root, file), startLine: line, ...(Number.isInteger(column) && column > 0 ? { startColumn: column } : {}) },
      ...(advisoryIds.length ? { advisoryIds: [...new Set(advisoryIds.map(id => String(id).toLowerCase()))].sort() } : {}),
    });
  };

  if (tool === 'gitleaks') {
    if (context.scanner !== 'secrets') throw new TypeError('UNSUPPORTED_TOOL_CAPABILITY');
    const items = data === null ? [] : data;
    if (!Array.isArray(items)) throw new TypeError('INVALID_GITLEAKS_JSON');
    for (const item of items) add('credential-exposure', item.File, item.StartLine, item.StartColumn);
  } else if (tool === 'semgrep-ce') {
    if (context.scanner !== 'sast') throw new TypeError('UNSUPPORTED_TOOL_CAPABILITY');
    if (!Array.isArray(data.results) || !context.ruleMap) throw new TypeError('SEMGREP_RULE_MAP_REQUIRED');
    for (const item of data.results) {
      const checkId = String(item.check_id || '');
      const category = context.ruleMap[checkId] ?? context.ruleMap[checkId.split('.').pop()];
      if (!category) throw new TypeError('UNMAPPED_SEMGREP_RULE');
      add(category, item.path, item.start?.line, item.start?.col);
    }
  } else if (tool === 'trivy') {
    const results = data.Results === undefined ? [] : data.Results;
    if (!Array.isArray(results)) throw new TypeError('INVALID_TRIVY_JSON');
    for (const result of results) {
      if (context.scanner === 'secrets') for (const secret of result.Secrets || []) add('credential-exposure', result.Target, secret.StartLine, secret.StartColumn);
      if (context.scanner === 'dependencies') for (const vulnerability of result.Vulnerabilities || []) {
        add('known-vulnerability', result.Target, 1, null, [
          vulnerability.VulnerabilityID,
          ...(vulnerability.Aliases || []),
          ...(vulnerability.VendorIDs || []),
        ]);
      }
    }
  } else if (tool === 'osv-scanner') {
    if (context.scanner !== 'dependencies') throw new TypeError('UNSUPPORTED_TOOL_CAPABILITY');
    const results = data.results === undefined || data.results === null ? [] : data.results;
    if (!Array.isArray(results)) throw new TypeError('INVALID_OSV_SCANNER_JSON');
    for (const result of results) {
      const file = result.source?.path || result.source?.name;
      if (!file) throw new TypeError('OSV_SOURCE_PATH_MISSING');
      for (const pkg of result.packages || []) {
        if (Array.isArray(pkg.groups) && pkg.groups.length > 0) {
          for (const group of pkg.groups) {
            add('known-vulnerability', file, 1, null, [...(group.ids || []), ...(group.aliases || [])]);
          }
        } else {
          for (const vulnerability of pkg.vulnerabilities || []) {
            add('known-vulnerability', file, 1, null, [vulnerability.id, ...(vulnerability.aliases || [])]);
          }
        }
      }
    }
  } else {
    throw new TypeError('UNSUPPORTED_TOOL_ADAPTER');
  }
  return findings.sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
}

module.exports = { parseExternalOutput, relativeFile };
