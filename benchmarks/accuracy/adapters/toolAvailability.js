'use strict';

const fs = require('node:fs');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const { validateAdapterDescriptor } = require('./contract');

function probePinnedTool(pin, executable, options = {}) {
  const descriptor = validateAdapterDescriptor({
    id: options.id,
    name: options.name,
    version: pin.version,
    ruleSetVersion: pin.ruleSetVersion,
    capabilities: pin.capabilities,
    configuration: options.configuration || {},
  });
  if (!executable || !fs.existsSync(executable)) {
    return { available: false, reason: 'TOOL_NOT_INSTALLED', adapter: descriptor };
  }
  try {
    const tmpHome = os.tmpdir();
    const versionText = execFileSync(executable, options.versionArgs || ['--version'], {
      encoding: 'utf8', timeout: options.probeTimeoutMs || 15000, windowsHide: true,
      env: {
        PATH: process.env.PATH || '',
        SystemRoot: process.env.SystemRoot || '',
        HOME: tmpHome,
        USERPROFILE: tmpHome,
        ...(options.probeEnv || {}),
      },
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const exactVersion = versionText.match(/(?:^|\s|v)(\d+\.\d+\.\d+)(?:\s|$)/)?.[1];
    if (exactVersion !== pin.version) return { available: false, reason: 'TOOL_VERSION_MISMATCH', adapter: descriptor };
    return { available: true, reason: null, adapter: descriptor, versionOutput: versionText.slice(0, 200) };
  } catch {
    return { available: false, reason: 'TOOL_PROBE_FAILED', adapter: descriptor };
  }
}

function createUnavailableResultAdapter(probe) {
  if (probe.available) throw new TypeError('An available tool requires its tool-specific result parser adapter');
  return {
    ...probe.adapter,
    supportsScenario: scenario => probe.adapter.capabilities.includes(scenario.scanner),
    async runScenario() { return { status: 'unavailable', findings: [], reason: probe.reason }; },
  };
}

module.exports = { createUnavailableResultAdapter, probePinnedTool };
