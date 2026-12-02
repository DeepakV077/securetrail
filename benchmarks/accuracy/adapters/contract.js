'use strict';

const REQUIRED_ADAPTER_FIELDS = ['id', 'name', 'version', 'ruleSetVersion'];
const SAFE_CONFIGURATION_KEYS = new Set([
  'offline', 'concurrency', 'split', 'snapshotVersion', 'advisorySnapshot', 'databaseSnapshot',
  'ruleConfigSha256', 'timeoutMs', 'mode', 'scanner', 'trial', 'temperature', 'coldWarm',
]);

function sanitizeConfiguration(configuration) {
  if (configuration === undefined) return undefined;
  if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) {
    throw new TypeError('Adapter configuration must be a plain metadata object');
  }
  const safe = {};
  for (const [key, value] of Object.entries(configuration)) {
    if (!SAFE_CONFIGURATION_KEYS.has(key)) throw new TypeError('Adapter configuration contains a non-portable or sensitive key');
    if (typeof value === 'string') {
      if (value.length > 120 || /[\\/]|^[a-z]:/i.test(value)) throw new TypeError('Adapter configuration contains a path or oversized value');
      safe[key] = value;
    } else if (typeof value === 'number' || typeof value === 'boolean' || value === null) safe[key] = value;
    else throw new TypeError('Adapter configuration values must be scalar metadata');
  }
  return safe;
}

function validateAdapterDescriptor(adapter) {
  if (!adapter || typeof adapter !== 'object') throw new TypeError('Adapter descriptor is required');
  for (const key of REQUIRED_ADAPTER_FIELDS) {
    if (typeof adapter[key] !== 'string' || !adapter[key].trim()) {
      throw new TypeError(`Adapter descriptor is missing ${key}`);
    }
  }
  if (!Array.isArray(adapter.capabilities)) throw new TypeError('Adapter capabilities must be an array');
  if (adapter.capabilities.some(value => typeof value !== 'string' || !value.trim())) {
    throw new TypeError('Adapter capabilities must contain non-empty strings');
  }
  return {
    id: adapter.id.trim(),
    name: adapter.name.trim(),
    version: adapter.version.trim(),
    ruleSetVersion: adapter.ruleSetVersion.trim(),
    capabilities: [...new Set(adapter.capabilities.map(value => value.trim()))].sort(),
    ...(adapter.configuration ? { configuration: sanitizeConfiguration(adapter.configuration) } : {}),
  };
}

module.exports = { sanitizeConfiguration, validateAdapterDescriptor };
