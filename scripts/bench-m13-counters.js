const fs = require('node:fs');
const path = require('node:path');
const { AsyncLocalStorage } = require('node:async_hooks');
const { createRequire } = require('node:module');
const { performance } = require('node:perf_hooks');

module.exports = function installCounters(build, fixture) {
  const stages = new AsyncLocalStorage();
  const counts = Object.create(null);
  const reads = new Map();
  const caches = new WeakSet();
  let peakCacheEntries = 0;
  let peakCacheTextBytes = 0;
  let maxCacheResidenceMs = 0;
  let crossModuleHeapBytes = 0;
  let crossModuleAstEntries = 0;
  function add(name, amount = 1) {
    const stage = stages.getStore() ?? 'discovery';
    const counters = counts[stage] ??= Object.create(null);
    counters[name] = (counters[name] ?? 0) + amount;
  }
  function wrap(object, key, observe) {
    const original = object[key];
    object[key] = function (...args) { return observe(original.bind(this), args); };
  }
  for (const name of ['statSync', 'lstatSync', 'fstatSync', 'openSync']) {
    wrap(fs, name, (call, args) => { add(name); return call(...args); });
  }
  const native = fs.realpathSync.native;
  wrap(fs, 'realpathSync', (call, args) => { add('realpathSync'); return call(...args); });
  fs.realpathSync.native = (...args) => { add('nativeRealpath'); return native(...args); };
  wrap(fs, 'readSync', (call, args) => {
    const bytes = call(...args);
    add('readSync');
    add('bytes', bytes);
    return bytes;
  });
  for (const name of ['lstat', 'stat', 'readdir']) {
    wrap(fs.promises, name, (call, args) => { add(name); return call(...args); });
  }
  wrap(fs.promises, 'open', async (call, args) => {
    add('open');
    const handle = await call(...args);
    wrap(handle, 'stat', (stat, parameters) => { add('descriptorStat'); return stat(...parameters); });
    wrap(handle, 'read', async (read, parameters) => {
      const result = await read(...parameters);
      add('descriptorRead');
      add('bytes', result.bytesRead);
      return result;
    });
    return handle;
  });
  const localRequire = createRequire(path.resolve(build, 'package.json'));
  wrap(localRequire('@babel/parser'), 'parse', (call, args) => { add('babelParses'); return call(...args); });
  const fsModule = require(path.resolve(build, 'dist/utils/filesystem/safeFs'));
  wrap(fsModule, 'readFileSafe', (call, args) => {
    const file = path.resolve(args[1], args[0]);
    const relative = path.relative(fixture, file);
    if (relative && !relative.startsWith('..') && !path.isAbsolute(relative)) {
      reads.set(relative, (reads.get(relative) ?? 0) + 1);
      add('fixtureReads');
    }
    return call(...args);
  });
  const classifier = require(path.resolve(build, 'dist/utils/filesystem/fileClassifier'));
  wrap(classifier, 'decodeTextBuffer', (call, args) => { add('decodes'); return call(...args); });
  for (const [module, method, label] of [
    ['core/engine/fileCoverage', 'summarizeFileOutcomes', 'aggregationMs'],
    ['scanners/sast/analysis/moduleSummary', 'propagateCrossModuleSummaries', 'propagationMs'],
  ]) {
    let implementation;
    try { implementation = require(path.resolve(build, 'dist', module)); }
    catch (error) { if (error.code === 'MODULE_NOT_FOUND') continue; throw error; }
    wrap(implementation, method, (call, args) => {
      const start = performance.now();
      if (label === 'propagationMs') {
        crossModuleAstEntries = Math.max(crossModuleAstEntries, args[1].size);
        crossModuleHeapBytes = Math.max(crossModuleHeapBytes, process.memoryUsage().heapUsed);
      }
      try { return call(...args); }
      finally { add(label, performance.now() - start); }
    });
  }

  return {
    scan(scanner, context) {
      const cache = context.sharedCache?.astCache;
      if (cache && !caches.has(cache)) {
        caches.add(cache);
        const inserted = new Map();
        let textBytes = 0;
        function retire(key) {
          const entry = inserted.get(key);
          if (!entry) return;
          maxCacheResidenceMs = Math.max(maxCacheResidenceMs, performance.now() - entry.at);
          textBytes -= entry.bytes;
          inserted.delete(key);
        }
        wrap(cache, 'get', (call, args) => {
          const value = call(...args);
          add(value === undefined ? 'astKeyMisses' : 'astKeyHits');
          return value;
        });
        wrap(cache, 'set', (call, args) => {
          retire(args[0]);
          const bytes = args[1].lines.reduce((sum, line) => sum + Buffer.byteLength(line), 0);
          textBytes += bytes;
          inserted.set(args[0], { at: performance.now(), bytes });
          const result = call(...args);
          peakCacheEntries = Math.max(peakCacheEntries, cache.size);
          peakCacheTextBytes = Math.max(peakCacheTextBytes, textBytes);
          return result;
        });
        wrap(cache, 'delete', (call, args) => { retire(args[0]); return call(...args); });
        wrap(cache, 'clear', (call, args) => {
          for (const key of inserted.keys()) retire(key);
          return call(...args);
        });
      }
      return stages.run(scanner.id, () => scanner.scan(context));
    },
    report() {
      return {
        stages: counts,
        distinctReadPaths: reads.size,
        repeatedReads: Array.from(reads.values()).reduce((sum, count) => sum + count - 1, 0),
        peakCacheEntries, peakCacheTextBytes, maxCacheResidenceMs, crossModuleHeapBytes, crossModuleAstEntries,
      };
    },
  };
};
