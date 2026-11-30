// Run with two built project roots, a comma-separated file-count list, and trial count.
// Runs one child process at a time on identical synthetic inputs for both builds.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { monitorEventLoopDelay, performance } = require('node:perf_hooks');
const { setTimeout: delay } = require('node:timers/promises');

async function measure(build, fixture, count, concurrency, cancel) {
  const counters = process.env.SECURETRAIL_M13_COUNTERS === '1'
    ? require('./bench-m13-counters')(build, fixture)
    : undefined;
  const { ScanEngine, ScannerRegistry, createDefaultScannerRegistry } = require(path.resolve(build, 'dist/core'));
  const selected = ['secrets', 'environment', 'sast'];
  const builtins = createDefaultScannerRegistry();
  const controller = new AbortController();
  let abortAt;
  let timer;
  const registry = cancel || counters ? new ScannerRegistry() : builtins;
  if (cancel || counters) {
    for (const scanner of builtins.select(selected)) {
      registry.register({
        id: scanner.id, name: scanner.name, version: scanner.version, supportedExtensions: scanner.supportedExtensions,
        scan(context) {
          if (cancel && scanner.id === 'sast') {
            timer = setTimeout(() => {
              abortAt = performance.now();
              controller.abort();
            }, 30);
          }
          return counters ? counters.scan(scanner, context) : scanner.scan(context);
        },
      });
    }
  }
  const engine = new ScanEngine(registry);
  const histogram = monitorEventLoopDelay({ resolution: 10 });
  histogram.enable();
  await delay(25);
  histogram.reset();
  let peakHeap = process.memoryUsage().heapUsed;
  const sampleHeap = () => { peakHeap = Math.max(peakHeap, process.memoryUsage().heapUsed); };
  const sampler = setInterval(sampleHeap, 10);
  const cpuStart = process.cpuUsage();
  const started = performance.now();
  let report;
  try {
    report = await engine.run({
      root: fixture, scanners: selected, offline: true,
      ignoreProjectConfig: true, abortSignal: controller.signal,
      configOverrides: { maxFiles: count + 1, scannerTimeoutMs: 120000, concurrency },
    });
  } finally {
    clearInterval(sampler);
    clearTimeout(timer);
  }
  const completed = performance.now();
  if (cancel && abortAt === undefined) throw new Error('SAST completed before the cancellation timer fired');
  const cpu = process.cpuUsage(cpuStart);
  sampleHeap();
  await delay(20);
  histogram.disable();
  const fingerprints = report.findings.map(finding => finding.fingerprint).sort();
  return {
    ...(counters ? { counters: counters.report() } : {}),
    count, concurrency, cancel,
    runtimeMs: completed - started,
    cpuMs: (cpu.user + cpu.system) / 1000,
    peakRssKiB: process.resourceUsage().maxRSS,
    sampledPeakHeapBytes: peakHeap,
    eventLoopP99Ms: histogram.percentile(99) / 1e6,
    eventLoopMaxMs: histogram.max / 1e6,
    cancelDispatchMs: abortAt === undefined ? null : abortAt - started,
    cancellationLatencyMs: abortAt === undefined ? null : completed - abortAt,
    findingCount: fingerprints.length,
    findingHash: createHash('sha256').update(JSON.stringify(fingerprints)).digest('hex'),
    scanComplete: report.coverage?.isComplete,
    discovered: report.coverage?.discoveredFiles,
    analyzed: report.coverage?.analyzedFiles,
    scannerCoverage: report.scanners.map(scanner => ({
      id: scanner.scannerId, status: scanner.status, coverage: scanner.coverage,
    })),
  };
}

function createFixture(root, count) {
  const mixed = process.env.SECURETRAIL_M13_MIXED === '1';
  for (let index = 0; index < count; index++) {
    const dir = path.join(root, 'src', String(Math.floor(index / 100)));
    if (index % 100 === 0) fs.mkdirSync(dir, { recursive: true });
    const source = [
      `export function calculate${index}(value: number) {`,
      '  const doubled = value * 2;',
      '  if (doubled > 100) return String(doubled - 1);',
      '  return String(doubled);',
      '}',
      ...(index === 0 ? ['export function sample(req: any) { eval(req.query.input); }'] : []),
      ...(mixed && index % 20 === 1 ? ['export const setting = process.env.BENCH_SETTING;'] : []),
      ...(mixed && index % 100 === 99 ? [`import { calculate${index - 99} } from './file-${index - 99}';`] : []),
      ...(mixed && index === 2 ? ['// bounded synthetic padding\n'.repeat(4096)] : []),
    ].join('\n');
    const embedded = mixed && index % 100 === 3;
    fs.writeFileSync(path.join(dir, `file-${index}.${embedded ? 'vue' : 'ts'}`),
      embedded ? `<script lang="ts">\n${source}\n</script>\n<template><div /></template>` : source);
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === '--worker') {
    const [, build, fixture, count, concurrency, mode] = args;
    console.log(JSON.stringify(await measure(build, fixture, Number(count), Number(concurrency), mode === 'cancel')));
    return;
  }
  const [baseline, candidate, requestedCounts = '100,1000,5000', trialArg = '1'] = args;
  const counts = requestedCounts.split(',').map(Number);
  const trials = Number(trialArg);
  if (!baseline || !candidate || !counts.every(value => Number.isInteger(value) && value > 0 && value <= 10000) ||
      !Number.isInteger(trials) || trials < 1 || trials > 5) {
    throw new Error('Usage: node scripts/bench-m13.js <baseline build root> <candidate build root> [100,1000,5000] [trials]');
  }
  const versions = [['m13.2', baseline], ['candidate', candidate]];
  const tempRoot = fs.realpathSync.native(os.tmpdir());
  for (const count of counts) {
    const fixture = fs.mkdtempSync(path.join(tempRoot, 'securetrail-bench-m13-'));
    try {
      createFixture(fixture, count);
      for (const concurrency of [1, 4]) {
        for (let trial = 1; trial <= trials; trial++) {
          const order = trial % 2 === 1 ? versions : [...versions].reverse();
          for (const [revision, build] of order) {
            const modes = count === 1000 && trial === 1 ? ['scan', 'cancel'] : ['scan'];
            for (const mode of modes) {
              const profileDir = process.env.SECURETRAIL_M13_PROFILE_DIR;
              const profile = profileDir && count === 1000 && concurrency === 1 && trial === 1 &&
                revision === 'candidate' && mode === 'scan';
              const worker = [
                __filename, '--worker', build, fixture, String(count), String(concurrency), mode,
              ];
              const options = { encoding: 'utf8', timeout: 150000, windowsHide: true };
              const raw = execFileSync(process.execPath, worker, options);
              console.log(JSON.stringify({ revision, trial, ...JSON.parse(raw) }));
              if (profile) execFileSync(process.execPath, ['--cpu-prof', '--cpu-prof-dir', profileDir, ...worker], options);
            }
          }
        }
      }
    } finally {
      if (path.relative(tempRoot, path.dirname(fs.realpathSync.native(fixture)))) {
        throw new Error('Benchmark fixture escaped the temporary directory');
      }
      fs.rmSync(fixture, { recursive: true, force: true });
    }
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
