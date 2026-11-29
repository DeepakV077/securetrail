// scripts/bench-stage-c.js
// Reproducible Stage C benchmark & profiler for SecureTrail (100, 1,000, and 5,000 files).
// Measures duration (median/p95), coverage, findings, completeness, RSS/heap/external memory,
// and event-loop delay across --secrets, --environment, --sast, --dependencies, and --all.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { monitorEventLoopDelay } = require('perf_hooks');
const { ScanEngine, createDefaultScannerRegistry } = require('../dist/core');

function encodeUtf16LeBom(text) {
  return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
}

function makeSourceFile(idx, isTsx) {
  const lines = [
    'import * as path from "path";',
    `export interface ServiceCfg${idx} { port: number; region: string; }`,
    `export function computeRoute${idx}(input: string, flag: boolean): string {`,
    '  const normalized = input.trim();',
    '  if (flag) return path.join("/srv", normalized);',
    '  return normalized;',
    '}',
  ];
  if (idx % 5 === 0) {
    lines.push(`export const envVal${idx} = process.env.SERVICE_MODE_${idx} || "standard";`);
  }
  if (isTsx) {
    lines.push(`export function Widget${idx}() { return <div data-id="${idx}">ok</div>; }`);
  }
  return lines.join('\n') + '\n';
}

function createStageCFixture(fileCount) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), `st-stagec-${fileCount}-`));

  // Root package.json + lockfile + nested workspace
  fs.writeFileSync(
    path.join(root, 'package.json'),
    JSON.stringify({
      name: `stagec-fixture-${fileCount}`,
      private: true,
      workspaces: ['packages/*'],
      dependencies: { ms: '^2.1.3', lodash: '^4.17.21' },
    })
  );
  fs.writeFileSync(
    path.join(root, 'package-lock.json'),
    JSON.stringify({
      name: `stagec-fixture-${fileCount}`,
      lockfileVersion: 3,
      packages: {
        '': { name: `stagec-fixture-${fileCount}`, dependencies: { ms: '^2.1.3', lodash: '^4.17.21' } },
        'node_modules/ms': { version: '2.1.3', integrity: 'sha512-x' },
        'node_modules/lodash': { version: '4.17.21', integrity: 'sha512-y' },
      },
    })
  );

  // Nested workspaces
  for (let w = 0; w < 3; w++) {
    const wsDir = path.join(root, 'packages', `svc-${w}`);
    fs.mkdirSync(path.join(wsDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(wsDir, 'package.json'),
      JSON.stringify({ name: `@stagec/svc-${w}`, dependencies: { ms: '^2.1.3' } })
    );
  }

  // .securetrailignore + ignored file + generated file + binary file + .env + config.yml
  fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored/\n*.ignored.ts\n');
  fs.mkdirSync(path.join(root, 'ignored'), { recursive: true });
  fs.writeFileSync(path.join(root, 'ignored', 'skip.ts'), 'export const skipped = true;\n');
  fs.writeFileSync(path.join(root, 'bundle.min.js'), 'function a(){return 1}\n');
  fs.writeFileSync(path.join(root, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  fs.writeFileSync(
    path.join(root, '.env'),
    'export API_KEY="synth_env_api_key_987654321"\nAPP_PORT=3000\n'
  );
  fs.writeFileSync(
    path.join(root, 'config.yml'),
    'service:\n  name: stagec\n  api_key: synth_yaml_api_key_987654321\n'
  );

  // Planted deterministic synthetic secrets
  const plantedDir = path.join(root, 'packages', 'svc-0', 'src', 'deep', 'nested');
  fs.mkdirSync(plantedDir, { recursive: true });
  const ghTok = ['ghp_', 'StageCSynth9876543210AbCdEfGhIjKlMnO'].join('');
  fs.writeFileSync(
    path.join(plantedDir, 'planted-provider.ts'),
    `export const gh = "${ghTok}";\n`
  );
  fs.writeFileSync(
    path.join(plantedDir, 'planted-db.ts'),
    'export const db = "postgresql://svc:SynthDbPass_987654@db.internal:5432/app";\n'
  );
  const longPad = 'a'.repeat(8150);
  fs.writeFileSync(
    path.join(plantedDir, 'planted-longline.js'),
    `${longPad} const api_key = "synth_longline_key_987654321";\n`
  );
  fs.writeFileSync(
    path.join(plantedDir, 'planted-utf16.ts'),
    encodeUtf16LeBom('export const utf16_secret = "synth_utf16_secret_987654";\n')
  );

  // Populate remaining realistic JS/TS/JSX/TSX files across nested directories
  const reserved = 12;
  const remaining = Math.max(0, fileCount - reserved);
  const exts = ['.ts', '.js', '.tsx', '.jsx'];
  for (let i = 0; i < remaining; i++) {
    const ws = i % 3;
    const depthDir = path.join(root, 'packages', `svc-${ws}`, 'src', `mod-${Math.floor(i / 40)}`, `sub-${i % 4}`);
    fs.mkdirSync(depthDir, { recursive: true });
    const ext = exts[i % exts.length];
    const isTsx = ext === '.tsx' || ext === '.jsx';
    fs.writeFileSync(path.join(depthDir, `file-${i}${ext}`), makeSourceFile(i, isTsx));
  }

  return root;
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const medianMs = sorted.length % 2 === 0 ? Math.round((sorted[mid - 1] + sorted[mid]) / 2) : sorted[mid];
  const p95Idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return { medianMs, p95Ms: sorted[p95Idx], minMs: sorted[0], maxMs: sorted[sorted.length - 1], runs: sorted };
}

async function runScenario(root, count, label, scanners, iterations, concurrency) {
  const engine = new ScanEngine(createDefaultScannerRegistry());
  const configOverrides = concurrency ? { concurrency } : undefined;

  // Warm-up
  await engine.run({ root, scanners, offline: true, configOverrides });

  const durations = [];
  let peakRssMB = 0;
  let peakHeapMB = 0;
  let peakExternalMB = 0;
  let maxElDelayMs = 0;
  let lastReport;

  for (let i = 0; i < iterations; i++) {
    const eld = monitorEventLoopDelay({ resolution: 20 });
    eld.enable();
    const t0 = performance.now();
    lastReport = await engine.run({ root, scanners, offline: true, configOverrides });
    const elapsed = Math.round(performance.now() - t0);
    eld.disable();
    durations.push(elapsed);

    const mem = process.memoryUsage();
    peakRssMB = Math.max(peakRssMB, Math.round(mem.rss / 1024 / 1024));
    peakHeapMB = Math.max(peakHeapMB, Math.round(mem.heapUsed / 1024 / 1024));
    peakExternalMB = Math.max(peakExternalMB, Math.round(mem.external / 1024 / 1024));
    maxElDelayMs = Math.max(maxElDelayMs, Math.round(eld.max / 1e6));
  }

  const byScanner = {};
  for (const s of lastReport.scanners) {
    byScanner[s.scannerId] = { status: s.status, durationMs: s.durationMs, findings: s.findingsCount };
  }

  return {
    dataset: count,
    scenario: label,
    scanners,
    ...summarize(durations),
    discovered: lastReport.coverage?.discoveredFiles ?? 0,
    analyzed: lastReport.coverage?.analyzedFiles ?? 0,
    findings: lastReport.findings.length,
    overallStatus: lastReport.overallStatus,
    isComplete: lastReport.coverage?.isComplete ?? false,
    peakRssMB,
    peakHeapMB,
    peakExternalMB,
    maxElDelayMs,
    byScanner,
  };
}

async function main() {
  const onlyArg = process.argv.find((a) => a.startsWith('--sizes='));
  const sizes = onlyArg
    ? onlyArg.replace('--sizes=', '').split(',').map((n) => Number(n))
    : [100, 1000, 5000];

  console.log(
    JSON.stringify({
      environment: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        cpuModel: os.cpus()[0]?.model,
        totalMemMB: Math.round(os.totalmem() / 1024 / 1024),
      },
    })
  );

  const scenarios = [
    { label: 'Secrets', scanners: ['secrets'] },
    { label: 'Environment', scanners: ['environment'] },
    { label: 'SAST', scanners: ['sast'] },
    { label: 'Dependencies', scanners: ['dependencies'] },
    { label: 'All', scanners: ['secrets', 'environment', 'dependencies', 'sast'] },
  ];

  const results = [];
  for (const size of sizes) {
    const iters = size >= 5000 ? 3 : 5;
    const fixture = createStageCFixture(size);
    try {
      for (const sc of scenarios) {
        const res = await runScenario(fixture, size, sc.label, sc.scanners, iters);
        results.push(res);
        console.log(JSON.stringify(res));
      }
      if (size === 5000) {
        const resC1 = await runScenario(
          fixture,
          size,
          'All (concurrency=1)',
          ['secrets', 'environment', 'dependencies', 'sast'],
          iters,
          1
        );
        results.push(resC1);
        console.log(JSON.stringify(resC1));
      }
    } finally {
      fs.rmSync(fixture, { recursive: true, force: true });
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
