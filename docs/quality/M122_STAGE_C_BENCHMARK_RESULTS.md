# SecureTrail M12.2 Stage C — Benchmark Results

## Environment

- **Node.js**: `v24.5.0`
- **OS / Arch**: `win32` (`x64`)
- **CPU**: `Intel(R) Core(TM) Ultra 5 125H` (18 logical CPUs)
- **RAM**: `15,801 MB`

## Methodology

- Generated via [bench-stage-c.js](../../scripts/bench-stage-c.js) with realistic `.ts`, `.js`, `.tsx`, `.jsx` files, nested workspaces (`packages/svc-0..2`), `.env`, `config.yml`, `.securetrailignore`, generated `.min.js`, binary `.png`, and 5 planted synthetic secrets (`.env` key, YAML key, GitHub token, DB URI, >8KB long-line secret, UTF-16 LE secret).
- **Warm-up**: 1 unmeasured warm-up run per scenario.
- **Measured iterations**: 5 iterations for `100` and `1,000` files; 3 iterations for `5,000` files.
- Note: `SAST` reports `overallStatus: "partial"` on these fixtures because `planted-longline.js` (>8KB single line) triggers the intentional minified-file guard (`SAST_BUDGET_EXCEEDED`), not a timeout.

## Before / After Comparison

| Dataset | Scanner | Before median | After median | Improvement | Peak RSS (After) | Findings preserved | Complete |
|---|---|---:|---:|---:|---:|---|---|
| 100 | Secrets | 919 ms | 303 ms | **3.03x** | 89 MB | Yes (5) | Yes |
| 100 | Environment | 533 ms | 306 ms | **1.74x** | 93 MB | Yes (20) | Yes |
| 100 | SAST | 525 ms | 306 ms | **1.72x** | 139 MB | Yes (0) | Partial (minified guard) |
| 100 | Dependencies | 178 ms | 154 ms | **1.16x** | 166 MB | Yes (0) | Yes |
| 100 | All | 1,409 ms | 500 ms | **2.82x** | 223 MB | Yes (25) | Partial (minified guard) |
| 1,000 | Secrets | 6,532 ms | 2,416 ms | **2.70x** | 237 MB | Yes (5) | Yes |
| 1,000 | Environment | 4,902 ms | 2,505 ms | **1.96x** | 293 MB | Yes (200) | Yes |
| 1,000 | SAST | 4,995 ms | 2,728 ms | **1.83x** | 314 MB | Yes (0) | Partial (minified guard) |
| 1,000 | Dependencies | 1,516 ms | 2,114 ms | 0.72x* | 332 MB | Yes (0) | Yes |
| 1,000 | All | 17,838 ms | 6,327 ms | **2.82x** | 320 MB | Yes (205) | Partial (minified guard) |
| 5,000 | Secrets | 42,860 ms (timedOut @ 30s) | 12,429 ms | **3.45x (now passes)** | 132 MB | Yes (5) | Yes |
| 5,000 | Environment | Not completed (aborted baseline) | 12,686 ms | — | 316 MB | Yes (1000) | Yes |
| 5,000 | SAST | Not completed (aborted baseline) | 23,828 ms | — | 333 MB | Yes (0) | Partial (minified guard) |
| 5,000 | Dependencies | Not completed (aborted baseline) | 12,316 ms | — | 348 MB | Yes (0) | Yes |
| 5,000 | All (concurrency=4) | Not completed (aborted baseline) | 31,615 ms | — | 329 MB | Yes (1005) | Partial (minified guard) |
| 5,000 | All (concurrency=1) | Not completed (aborted baseline) | 22,815 ms | — | 331 MB | Yes (1005) | Partial (minified guard) |

*\*`Dependencies` scanner execution itself was 22–31 ms on 1,000 files; total wall-clock variance reflects Windows filesystem `open/read` variance in `walkFilesSafe` (`isBinaryFileByMagic`).*

## Event-Loop Delay & Memory Observations

- **1,000 files `All` max event-loop delay**: reduced from **4,247 ms** to **223 ms** (**19x reduction**).
- **5,000 files `Secrets` max event-loop delay**: reduced from **17,599 ms** (causing 30s timeout) to **577 ms** (**30.5x reduction**).
- **Peak RSS**: remained bounded at **89–348 MB** across all 100–5,000 file scenarios, with `sharedCache` cleared unconditionally in `ScanEngine.run()`.
