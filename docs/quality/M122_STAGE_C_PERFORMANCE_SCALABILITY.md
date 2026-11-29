# SecureTrail M12.2 Stage C — Performance, Scalability & Resource Control

## Overview

Stage C addresses large-repository scalability (100, 1,000, and 5,000 files) while preserving SecureTrail's detection accuracy, scan completeness, cancellation safety, memory bounds, and security boundaries.

## Profiling-Driven Bottlenecks & Fixes

V8 CPU profiling (`node` `inspector` `Profiler`) on 1,000-file repositories revealed that the primary bottleneck was **not** AST traversal alone, but repeated synchronous filesystem syscalls and unbatched I/O:

1. **`resolveWithinRoot` / `readFileSafe` (`src/utils/filesystem/safeFs.ts`) — 47.4%–58.6% of CPU time**:
   - **Root Cause**: `resolveWithinRoot` called `fs.realpathSync(root)` and `fs.realpathSync(candidate)` on every file read (~20 `lstat` syscalls per file on Windows).
   - **Fix**: Added `PathResolutionCache` (`rootRealpaths` keyed by `root`, bounded to 256 roots; `dirRealpaths` keyed by parent directory, bounded to 4,096 dirs). Regular files verify parent-directory realpath boundary + single `fs.lstatSync(candidate)`; symlinks still fall back to full `fs.realpathSync(candidate)`.
2. **`findGitRoot` (`src/utils/git/gitContext.ts`) — 26.5% of Secrets CPU time**:
   - **Root Cause**: `inspectGitContext` walked parent directories with `fs.existsSync` + `fs.statSync` for every file independently.
   - **Fix**: Added per-invocation directory memoization (`dirCache: Map<string, string | null>`) in `inspectGitContext` / `findGitRoot`.
3. **`walkFilesSafe` (`src/utils/filesystem/safeFs.ts`) — 71.7% idle I/O wait**:
   - **Root Cause**: Sequential `await fs.promises.lstat` per file entry in `walkDir`.
   - **Fix**: Batched `lstat` calls in deterministic groups of 16 (`Promise.all`) while preserving lexicographical output order.
4. **Babel Parsing & AST Reuse (`src/core/engine/scanContext.ts`, `scanEngine.ts`, `astParser.ts`, `variableUsageAnalyzer.ts`) — 10.4%–11.3% of Env/SAST CPU**:
   - **Root Cause**: Per-file `ParserPlugin[]` array allocations and duplicate Babel parses between `EnvironmentScanner` and `SastScanner` in `--all` mode.
   - **Fix**: Cached immutable `ParserPlugin[]` arrays and added a bounded per-scan `ScanSharedCache` (`maxAstCacheEntries = 256`) on `ScanContext`, cleared unconditionally in `ScanEngine.run()`'s `finally` block.

## Worker Threads Decision

Worker threads were **not** adopted in Stage C. Profiling showed >75% of baseline time was `lstat`/`existsSync`/sequential I/O, while Babel parsing on 1,000 100-line files accounted for ~10–11% (~0.8s) with `setImmediate` cooperative yields every 10 files (`maxElDelayMs` 60–223ms after optimization). Serializing ASTs/findings across worker boundaries would add IPC complexity and memory overhead without addressing the primary syscall/I/O bottleneck.

## Resource & Memory Controls

- **Bounded concurrency**: `ScanEngine` executes scanners in batches of `Math.max(1, config.concurrency)`, scheduling fast I/O scanners (`secrets`, `dependencies`) before AST scanners (`environment`, `sast`) on repos ≥ 200 files.
- **Bounded caches**: `PathResolutionCache` (`256` roots, `4,096` dirs) and `astCache` (`256` ASTs) are strictly bounded and cleared in `finally` at the end of every scan.
- **Cooperative cancellation & timeouts**: Preserves partial findings emitted before timeout/cancellation, ignores late findings after abort, and prevents unhandled promise rejections.
