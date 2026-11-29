// scripts/bench.js
// Reproducible realistic benchmark for SecureTrail (100-line TS/JS/JSX files).
// Synthetic benchmarks measure local behavior and are not production performance guarantees.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { ScanEngine, createDefaultScannerRegistry } = require('../dist/core');

function makeRealistic100LineFile(idx) {
  const lines = [
    'import * as path from "path";',
    `export interface Config${idx} { port: number; mode: string; }`,
  ];
  for (let k = 0; k < 22; k++) {
    lines.push(`export function helper${idx}_${k}(a: number, b: number): number {`);
    lines.push(`  const sum = a + b + ${k};`);
    lines.push('  if (sum > 100) return sum - 1;');
    lines.push('  return sum;');
    lines.push('}');
  }
  if (idx % 10 === 0) {
    lines.push(`export const envPort${idx} = process.env.APP_PORT_${idx} || "3000";`);
  }
  return lines.join('\n') + '\n';
}

function makeFixture(count, opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'st-bench-'));
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({
      name: 'bench-' + count,
      workspaces: opts.monorepo ? ['apps/*'] : undefined,
      dependencies: { ms: '^2.1.3' },
    })
  );
  fs.writeFileSync(
    path.join(dir, 'package-lock.json'),
    JSON.stringify({
      name: 'bench-' + count,
      lockfileVersion: 3,
      packages: {
        '': { name: 'bench-' + count },
        'node_modules/ms': { version: '2.1.3', integrity: 'sha512-x' },
      },
    })
  );

  if (opts.monorepo) {
    for (let w = 0; w < 4; w++) {
      const wp = path.join(dir, 'apps/app-' + w);
      fs.mkdirSync(wp, { recursive: true });
      fs.writeFileSync(
        path.join(wp, 'package.json'),
        JSON.stringify({ name: '@bench/app-' + w, dependencies: { ms: '^2.1.3' } })
      );
    }
  }

  for (let i = 0; i < count; i++) {
    const sub = opts.monorepo ? 'apps/app-' + (i % 4) + '/src' : 'src/mod' + Math.floor(i / 25);
    const ext = i % 15 === 0 ? '.tsx' : '.ts';
    const fp = path.join(dir, sub, 'file' + i + ext);
    fs.mkdirSync(path.dirname(fp), { recursive: true });
    fs.writeFileSync(fp, makeRealistic100LineFile(i));
  }
  return dir;
}

function stats(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0 ? Math.round((sorted[mid - 1] + sorted[mid]) / 2) : sorted[mid];
  const p95Idx = Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95));
  return { medianMs: median, p95Ms: sorted[p95Idx], runs: sorted };
}

async function measure(count, scanners, runs = 1) {
  const dir = makeFixture(count, { monorepo: count === 100 && scanners.length === 4 });
  const engine = new ScanEngine(createDefaultScannerRegistry());
  // Warm-up
  await engine.run({ root: dir, scanners, offline: true });

  const durations = [];
  let lastRep;
  for (let r = 0; r < runs; r++) {
    const t0 = performance.now();
    lastRep = await engine.run({ root: dir, scanners, offline: true });
    durations.push(Math.round(performance.now() - t0));
  }
  fs.rmSync(dir, { recursive: true, force: true });
  return {
    count,
    scanners: scanners.join(','),
    ...stats(durations),
    discovered: lastRep.coverage?.discoveredFiles,
    analyzed: lastRep.coverage?.analyzedFiles,
    rssMB: Math.round(process.memoryUsage().rss / 1024 / 1024),
  };
}

(async () => {
  const results = [];
  results.push(await measure(100, ['secrets'], 5));
  results.push(await measure(100, ['environment'], 5));
  results.push(await measure(100, ['sast'], 5));
  results.push(await measure(100, ['dependencies'], 5));
  results.push(await measure(100, ['secrets', 'environment', 'dependencies', 'sast'], 5));
  results.push(await measure(1000, ['environment'], 1));
  results.push(await measure(1000, ['sast'], 1));

  console.log(
    JSON.stringify(
      {
        note: 'Synthetic 100-line file fixture measurements; not a production performance guarantee.',
        node: process.version,
        platform: process.platform,
        arch: process.arch,
        cpus: os.cpus().length,
        results,
      },
      null,
      2
    )
  );
})();
