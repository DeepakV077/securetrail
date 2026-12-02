import * as fs from 'node:fs';
import * as path from 'node:path';
const { createUnavailableResultAdapter, probePinnedTool } = require('../../benchmarks/accuracy/adapters/toolAvailability');
const { parseExternalOutput } = require('../../benchmarks/accuracy/adapters/externalResults');
const { createExternalCliAdapter } = require('../../benchmarks/accuracy/adapters/externalCli');
const { runAdapter } = require('../../benchmarks/accuracy/runner');

describe('M14 pinned competitor adapter availability', () => {
  test('pins exact open-source releases and records capability scope', () => {
    const pins = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../benchmarks/accuracy/adapters/tool-pins.json'), 'utf8'));
    expect(pins.tools).toMatchObject({
      gitleaks: { version: '8.30.1', capabilities: ['secrets'] },
      'semgrep-ce': { version: '1.187.0', capabilities: ['sast'] },
      trivy: { version: '0.76.2', capabilities: ['secrets', 'dependencies'] },
      'osv-scanner': { version: '2.7.1', capabilities: ['dependencies'] },
    });
    for (const pin of Object.values(pins.tools) as Array<{ version: string; ruleSetVersion: string }>) {
      expect(pin.version).toMatch(/^\d+\.\d+\.\d+$/);
      expect(pin.ruleSetVersion.length).toBeGreaterThan(5);
    }
  });

  test('reports an absent pinned binary as unavailable rather than a false negative', async () => {
    const pin = { version: '8.30.1', ruleSetVersion: 'bundled-defaults@8.30.1', capabilities: ['secrets'] };
    const probe = probePinnedTool(pin, null, { id: 'gitleaks', name: 'Gitleaks' });
    expect(probe).toMatchObject({ available: false, reason: 'TOOL_NOT_INSTALLED' });
    const adapter = createUnavailableResultAdapter(probe);
    const results = await runAdapter(adapter, { scenarios: [{ id: 'secret-case', scanner: 'secrets', capability: 'supported', fixtures: [{ path: 'secret.txt', content: 'synthetic' }] }] });
    expect(results).toMatchObject([{ status: 'unavailable', reason: 'TOOL_NOT_INSTALLED', findings: [] }]);
  });

  test('normalizes competitor JSON without copying secret evidence into results', () => {
    const findings = parseExternalOutput('gitleaks', JSON.stringify([{
      File: 'src/app.js', StartLine: 3, StartColumn: 2, Secret: 'SyntheticOnlyCredentialValue', Match: 'token=synthetic',
    }]), { scanner: 'secrets', root: 'C:/fixture-root' });
    expect(findings).toMatchObject([{ category: 'credential-exposure', location: { file: 'src/app.js', startLine: 3, startColumn: 2 } }]);
    expect(JSON.stringify(findings)).not.toContain('SyntheticOnlyCredentialValue');
    expect(() => parseExternalOutput('semgrep-ce', JSON.stringify({ results: [{
      check_id: 'unmapped', path: 'src/app.js', start: { line: 1, col: 1 },
    }] }), { scanner: 'sast', root: 'C:/fixture-root', ruleMap: {} })).toThrow(/UNMAPPED_SEMGREP_RULE/);
    expect(() => parseExternalOutput('trivy', JSON.stringify({ Results: [{ Target: '../escape', Secrets: [{ StartLine: 1 }] }] }), {
      scanner: 'secrets', root: 'C:/fixture-root',
    })).toThrow(/TOOL_PATH_OUTSIDE_FIXTURE/);
    expect(parseExternalOutput('semgrep-ce', JSON.stringify({ results: [{
      check_id: 'custom.sql', path: 'src/app.ts', start: { line: 8, col: 4 },
    }] }), { scanner: 'sast', root: 'C:/fixture-root', ruleMap: { 'custom.sql': 'sql-injection' } }))
      .toMatchObject([{ category: 'sql-injection', location: { file: 'src/app.ts', startLine: 8, startColumn: 4 } }]);
    expect(parseExternalOutput('trivy', JSON.stringify({ Results: [{ Target: 'package-lock.json', Vulnerabilities: [{
      VulnerabilityID: 'GHSA-abcd', Aliases: ['CVE-2026-1234'],
    }] }] }), { scanner: 'dependencies', root: 'C:/fixture-root' }))
      .toMatchObject([{ category: 'known-vulnerability', advisoryIds: ['cve-2026-1234', 'ghsa-abcd'] }]);
    expect(parseExternalOutput('osv-scanner', JSON.stringify({ results: [{
      source: { path: 'go.mod' }, packages: [{ vulnerabilities: [{ id: 'GHSA-efgh', aliases: ['CVE-2026-9876'] }] }],
    }] }), { scanner: 'dependencies', root: 'C:/fixture-root' }))
      .toMatchObject([{ category: 'known-vulnerability', advisoryIds: ['cve-2026-9876', 'ghsa-efgh'] }]);
  });

  test('does not report a configured competitor adapter available without its executable', async () => {
    const adapter = createExternalCliAdapter({
      id: 'semgrep-ce', name: 'Semgrep CE', toolId: 'semgrep-ce', executable: null,
      pin: { version: '1.187.0', ruleSetVersion: 'explicit-local-rule-config-required', capabilities: ['sast'] },
    });
    expect(adapter.id).toBe('semgrep-ce');
    expect(adapter.supportsScenario({ scanner: 'sast', capability: 'supported' })).toBe(true);
    expect(await adapter.runScenario({}, {})).toMatchObject({ status: 'unavailable', reason: 'TOOL_NOT_INSTALLED' });
  });

  test('keeps an installed but unguarded CLI unavailable', async () => {
    const adapter = createExternalCliAdapter({
      id: 'semgrep-ce', name: 'Semgrep CE', toolId: 'semgrep-ce', executable: process.execPath,
      pin: { version: process.version.slice(1), ruleSetVersion: 'local-test-pin', capabilities: ['sast'] },
      argsForScenario: () => [],
    });
    expect(await adapter.runScenario({}, {})).toMatchObject({ status: 'unavailable', reason: 'OFFLINE_MODE_UNVERIFIED' });
  });

  test('normalizes real competitor empty outputs, Trivy VendorIDs, and prefixed Semgrep rule IDs', () => {
    expect(parseExternalOutput('gitleaks', 'null\n', { scanner: 'secrets', root: 'C:/fixture-root' })).toEqual([]);
    expect(parseExternalOutput('trivy', JSON.stringify({ SchemaVersion: 2 }), { scanner: 'secrets', root: 'C:/fixture-root' })).toEqual([]);
    expect(parseExternalOutput('osv-scanner', JSON.stringify({ results: null }), { scanner: 'dependencies', root: 'C:/fixture-root' })).toEqual([]);
    expect(parseExternalOutput('osv-scanner', JSON.stringify({ results: [{
      source: { path: 'requirements.txt' },
      packages: [{
        groups: [{ ids: ['PYSEC-2021-142', 'GHSA-8q59-q68h-6hv4'], aliases: ['CVE-2020-14343', 'GHSA-8q59-q68h-6hv4', 'PYSEC-2021-142'] }],
        vulnerabilities: [{ id: 'PYSEC-2021-142', aliases: ['CVE-2020-14343', 'GHSA-8q59-q68h-6hv4'] }, { id: 'GHSA-8q59-q68h-6hv4', aliases: ['CVE-2020-14343', 'PYSEC-2021-142'] }],
      }],
    }] }), { scanner: 'dependencies', root: 'C:/fixture-root' }))
      .toEqual([{ scanner: 'dependencies', category: 'known-vulnerability', location: { file: 'requirements.txt', startLine: 1 }, advisoryIds: ['cve-2020-14343', 'ghsa-8q59-q68h-6hv4', 'pysec-2021-142'] }]);
    expect(parseExternalOutput('trivy', JSON.stringify({ Results: [{ Target: 'package-lock.json', Vulnerabilities: [{
      VulnerabilityID: 'CVE-2022-25883', VendorIDs: ['GHSA-c2qf-rxjj-qqgw'],
    }] }] }), { scanner: 'dependencies', root: 'C:/fixture-root' }))
      .toMatchObject([{ category: 'known-vulnerability', advisoryIds: ['cve-2022-25883', 'ghsa-c2qf-rxjj-qqgw'] }]);
    expect(parseExternalOutput('semgrep-ce', JSON.stringify({ results: [{
      check_id: 'C.cache.njsscan.eval_nodejs', path: 'src/app.js', start: { line: 4, col: 2 },
    }] }), { scanner: 'sast', root: 'C:/fixture-root', ruleMap: { eval_nodejs: 'dynamic-code-execution' } }))
      .toMatchObject([{ category: 'dynamic-code-execution', location: { file: 'src/app.js', startLine: 4, startColumn: 2 } }]);
  });
});
