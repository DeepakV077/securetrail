'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { normalizeFile } = require('./evaluator');
const { validateAdapterDescriptor } = require('./adapters/contract');

function isWithin(parent, child) {
  const relative = path.relative(parent, child);
  return relative === '' || (relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function reasonCode(value) {
  const reason = typeof value === 'string' ? value : '';
  return /^[A-Z0-9_-]{1,80}$/.test(reason) ? reason : 'ADAPTER_REASON_REDACTED';
}

function materializeScenario(scenario) {
  const tempRoot = fs.realpathSync.native(os.tmpdir());
  const root = fs.mkdtempSync(path.join(tempRoot, 'securetrail-m14-scenario-'));
  const canonicalRoot = fs.realpathSync.native(root);
  if (!isWithin(tempRoot, canonicalRoot)) throw new Error('Temporary fixture containment failed');
  try {
    for (const fixture of scenario.fixtures) {
      const relative = normalizeFile(fixture.path);
      const target = path.resolve(canonicalRoot, ...relative.split('/'));
      if (!isWithin(canonicalRoot, target)) throw new Error('Fixture path containment failed');
      fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
      fs.writeFileSync(target, fixture.content, { flag: 'wx', mode: 0o600 });
    }
    const tracked = scenario.fixtures.filter(file => file.vcsStatus === 'tracked').map(file => normalizeFile(file.path));
    const ignored = scenario.fixtures.filter(file => file.vcsStatus === 'ignored').map(file => normalizeFile(file.path));
    if (tracked.length || ignored.length) {
      const template = path.join(canonicalRoot, '.git-template');
      const hooks = path.join(canonicalRoot, '.git-hooks-disabled');
      fs.mkdirSync(template, { mode: 0o700 });
      fs.mkdirSync(hooks, { mode: 0o700 });
      const env = {
        PATH: process.env.PATH || '',
        SystemRoot: process.env.SystemRoot || '',
        HOME: canonicalRoot,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: path.join(canonicalRoot, '.no-global-config'),
        GIT_TEMPLATE_DIR: template,
        GIT_TERMINAL_PROMPT: '0',
      };
      execFileSync('git', ['init', '--quiet', '--template', template], { cwd: canonicalRoot, env, stdio: 'ignore', windowsHide: true });
      if (tracked.length) {
        execFileSync('git', ['-c', `core.hooksPath=${hooks}`, 'add', '--', ...tracked], { cwd: canonicalRoot, env, stdio: 'ignore', windowsHide: true });
      }
      if (ignored.length) {
        const result = execFileSync('git', ['check-ignore', '--quiet', '--', ...ignored], { cwd: canonicalRoot, env, stdio: 'ignore', windowsHide: true });
        void result;
      }
    }
  } catch (error) {
    fs.rmSync(root, { recursive: true, force: true });
    throw error;
  }
  let disposed = false;
  return {
    root: canonicalRoot,
    dispose() {
      if (disposed) return;
      disposed = true;
      const current = fs.realpathSync.native(root);
      if (current !== canonicalRoot || !isWithin(tempRoot, current)) {
        throw new Error('Temporary fixture root changed during adapter execution');
      }
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

async function runAdapter(adapter, manifest, options = {}) {
  validateAdapterDescriptor(adapter);
  const scenarios = [...manifest.scenarios].sort((a, b) => a.id.localeCompare(b.id));
  const results = [];
  for (const scenario of scenarios) {
    if (options.signal?.aborted) {
      results.push({ scenarioId: scenario.id, status: 'incomplete', findings: [], reason: 'RUN_CANCELLED' });
      continue;
    }
    if (typeof adapter.supportsScenario === 'function' && !adapter.supportsScenario(scenario)) {
      results.push({ scenarioId: scenario.id, status: 'unsupported', capability: 'unsupported', findings: [], reason: 'CAPABILITY_NOT_SUPPORTED' });
      continue;
    }
    const fixture = materializeScenario(scenario);
    try {
      const result = await adapter.runScenario(scenario, { root: fixture.root, signal: options.signal });
      if (!result || !['completed', 'incomplete', 'failed', 'unsupported', 'unavailable'].includes(result.status)) {
        throw new Error('Invalid adapter result status');
      }
      results.push({
        scenarioId: scenario.id,
        status: result.status,
        ...(result.capability ? { capability: result.capability } : {}),
        findings: result.findings || [],
        ...(result.reason ? { reason: reasonCode(result.reason) } : {}),
      });
    } catch (error) {
      const code = error && typeof error.code === 'string' ? error.code : 'ADAPTER_ERROR';
      results.push({ scenarioId: scenario.id, status: 'failed', findings: [], reason: reasonCode(code) });
    } finally {
      fixture.dispose();
    }
  }
  return results;
}

module.exports = { isWithin, materializeScenario, reasonCode, runAdapter };
