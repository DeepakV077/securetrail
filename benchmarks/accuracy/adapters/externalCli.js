'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const { probePinnedTool, createUnavailableResultAdapter } = require('./toolAvailability');
const { parseExternalOutput } = require('./externalResults');

const execFileAsync = promisify(execFile);
const MAX_STDIO_BYTES = 8 * 1024 * 1024;

function createExternalCliAdapter(options) {
  const probe = probePinnedTool(options.pin, options.executable, {
    id: options.id,
    name: options.name,
    versionArgs: options.versionArgs,
    configuration: options.configuration,
    probeEnv: options.environment,
    probeTimeoutMs: options.probeTimeoutMs,
  });
  const configured = probe.available && typeof options.argsForScenario === 'function' && options.networkMode === 'verified-local-no-network';
  if (!probe.available || !configured) {
    return createUnavailableResultAdapter({
      ...probe,
      available: false,
      reason: !probe.available ? probe.reason
        : options.networkMode !== 'verified-local-no-network' ? 'OFFLINE_MODE_UNVERIFIED' : 'ADAPTER_CONFIGURATION_MISSING',
    });
  }
  return {
    ...probe.adapter,
    supportsScenario: scenario => options.pin.capabilities.includes(scenario.scanner) && scenario.capability === 'supported',
    async runScenario(scenario, context) {
      const args = options.argsForScenario({ root: context.root, scanner: scenario.scanner, scenario });
      if (!Array.isArray(args) || args.some(argument => typeof argument !== 'string')) {
        return { status: 'failed', findings: [], reason: 'ADAPTER_ARGUMENTS_INVALID' };
      }
      try {
        const result = await execFileAsync(options.executable, args, {
          cwd: context.root,
          windowsHide: true,
          shell: false,
          timeout: options.timeoutMs || 30000,
          maxBuffer: options.maxBuffer || MAX_STDIO_BYTES,
          signal: context.signal,
          encoding: 'utf8',
          env: {
            PATH: process.env.PATH || '',
            SystemRoot: process.env.SystemRoot || '',
            HOME: context.root,
            USERPROFILE: context.root,
            GIT_CONFIG_NOSYSTEM: '1',
            GIT_CONFIG_GLOBAL: require('node:path').join(context.root, '.no-global-config'),
            GIT_TERMINAL_PROMPT: '0',
            ...(options.environment || {}),
            ...(typeof options.envForScenario === 'function' ? options.envForScenario({ root: context.root, scanner: scenario.scanner, scenario }) : {}),
          },
        });
        return { status: 'completed', findings: parseExternalOutput(options.toolId, result.stdout, {
          root: context.root, scanner: scenario.scanner, ruleMap: options.ruleMap,
        }) };
      } catch (error) {
        if (context.signal?.aborted || error?.name === 'AbortError') return { status: 'incomplete', findings: [], reason: 'TOOL_CANCELLED' };
        if (error?.code === 'ETIMEDOUT' || error?.killed) return { status: 'incomplete', findings: [], reason: 'TOOL_TIMEOUT' };
        if (error?.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return { status: 'incomplete', findings: [], reason: 'TOOL_OUTPUT_LIMIT' };
        const exitCode = typeof error?.code === 'number' ? error.code : error?.status;
        if (typeof exitCode === 'number' && (options.acceptedExitCodes || [0]).includes(exitCode)) {
          try {
            return { status: 'completed', findings: parseExternalOutput(options.toolId, error.stdout || '', {
              root: context.root, scanner: scenario.scanner, ruleMap: options.ruleMap,
            }) };
          } catch { return { status: 'failed', findings: [], reason: 'TOOL_OUTPUT_INVALID' }; }
        }
        return { status: 'failed', findings: [], reason: 'TOOL_EXECUTION_FAILED' };
      }
    },
  };
}

module.exports = { MAX_STDIO_BYTES, createExternalCliAdapter };
