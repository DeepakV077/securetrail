const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { materializeScenario, runAdapter } = require('../../benchmarks/accuracy/runner');
export {};

function scenario(id: string, content = 'safe fixture\n', capability: 'supported' | 'unsupported' = 'supported') {
  return {
    id, scanner: 'secrets', capability,
    fixtures: [{ path: 'src/fixture.js', content }],
  };
}

describe('M14 isolated fixture runner', () => {
  test('writes only validated fixture paths and removes its private temporary root', () => {
    const fixture = materializeScenario(scenario('runner-safe'));
    expect(fs.readFileSync(path.join(fixture.root, 'src/fixture.js'), 'utf8')).toBe('safe fixture\n');
    expect(fixture.dispose()).toBeUndefined();
    expect(fs.existsSync(fixture.root)).toBe(false);
  });

  test('rejects traversal and absolute fixture paths before writing', () => {
    const bad = scenario('bad-path');
    bad.fixtures[0].path = '../escape.txt';
    expect(() => materializeScenario(bad)).toThrow(/escapes/);
  });

  test('creates requested tracked and ignored Git fixture states without executing fixture content', () => {
    const fixture = materializeScenario({ id: 'vcs-state', fixtures: [
      { path: '.gitignore', content: 'config/private.env\n' },
      { path: 'src/tracked.js', content: 'const inert = true;\n', vcsStatus: 'tracked' },
      { path: 'config/private.env', content: 'SYNTHETIC=not-a-secret\n', vcsStatus: 'ignored' },
    ] });
    try {
      const tracked = execFileSync('git', ['-C', fixture.root, 'ls-files', '--', 'src/tracked.js'], { encoding: 'utf8' }).trim();
      expect(tracked).toBe('src/tracked.js');
      expect(execFileSync('git', ['-C', fixture.root, 'check-ignore', '--quiet', '--', 'config/private.env']).status).toBeUndefined();
    } finally {
      fixture.dispose();
    }
  });

  test('runs serially, records unsupported capability, and cleans fixtures after adapter errors', async () => {
    const calls: string[] = [];
    let failedRoot = '';
    const adapter = {
      id: 'synthetic-adapter', name: 'Synthetic adapter', version: '1.0.0', ruleSetVersion: 'sha256:test',
      capabilities: ['secrets'],
      supportsScenario: (current: { capability: string }) => current.capability === 'supported',
      async runScenario(current: { id: string }, context: { root: string }) {
        calls.push(current.id);
        failedRoot = context.root;
        if (current.id === 'case-a') throw new Error('synthetic fixture content must not enter diagnostics');
        return { status: 'completed', findings: [], reason: 'SyntheticOnlySecret must not persist' };
      },
    };
    const results = await runAdapter(adapter, { scenarios: [
      scenario('case-b'), scenario('case-a'), scenario('case-unsupported', 'safe', 'unsupported'),
    ] });
    expect(calls).toEqual(['case-a', 'case-b']);
    expect(results.map((result: { scenarioId: string; status: string }) => [result.scenarioId, result.status])).toEqual([
      ['case-a', 'failed'], ['case-b', 'completed'], ['case-unsupported', 'unsupported'],
    ]);
    expect(results[0].reason).toBe('ADAPTER_ERROR');
    expect(results[0].reason).not.toContain('synthetic fixture content');
    expect(results[1].reason).toBe('ADAPTER_REASON_REDACTED');
    expect(fs.existsSync(failedRoot)).toBe(false);
  });
});
