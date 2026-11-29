# SecureTrail v1.2.1 — Release Candidate Notes

## Highlights

SecureTrail v1.2.1 hardens detection trust, configuration strictness, filesystem coverage transparency, and large-repository performance without altering the CLI contract or introducing new runtime dependencies.

## Changelog (Since v1.2.0)

### Security
- **Prototype-Pollution & Unsafe Config Rejection**: Recursively rejects `__proto__`, `prototype`, and `constructor` in `.securetrailrc.json`, `securetrail.config.json`, `--config` files, and programmatic overrides without echoing secret/allowlist values in errors (`src/core/config/configLoader.ts`).
- **Root-Escape Protection in `.securetrailignore`**: Rejects `..` traversal patterns in `.securetrailignore` with explicit `INVALID_IGNORE_PATTERN` diagnostics (`src/utils/ignoreConfig.ts`).
- **Symlink & Path Boundary Preservation**: Preserved full `realpathSync` symlink escape checks in `resolveWithinRoot` while caching verified root/parent realpaths per scan (`src/utils/filesystem/safeFs.ts`).

### Detection Accuracy
- **Encoding & BOM Support**: Decodes `UTF-8`, `UTF-8 BOM`, `UTF-16 LE BOM`, and `UTF-16 BE BOM` without misclassifying UTF-16 text as binary; rejects truncated UTF-16 (`UNSUPPORTED_ENCODING`) and binary NUL/magic-byte files (`BINARY_FILE_SKIPPED`); supports `CRLF`, `LF`, and `CR`-only line endings (`src/utils/filesystem/fileClassifier.ts`, `src/utils/filesystem/safeFs.ts`, `src/scanners/secrets/scanner.ts`).
- **Long-Line & Boundary-Crossing Secret Detection**: Replaces silent `MAX_LINE_SCAN_LENGTH` skipping with bounded overlapping chunk scanning (`8192`-char chunks, `2048`-char overlap, `1024`-chunk cap) and longest-match-by-position deduplication, detecting >512-char JWTs, connection strings, and variable-length provider tokens across chunk boundaries without duplicates (`src/scanners/secrets/utils/regexSafety.ts`, secret detectors).
- **`.env export` & YAML Secret Detection**: Supports `export KEY=VALUE` (with arbitrary whitespace, single/double/multiline quotes, and inline `#` comments) and nested quoted/unquoted YAML scalar secrets (`src/scanners/secrets/detectors/genericDetector.ts`).
- **Authoritative Coverage & Binary Accounting**: Counts binary files (`BINARY_FILE_SKIPPED`), generated artifacts, oversized files, excluded files, unsupported files, and read failures once per scan and surfaces consistent `coverage` and `isComplete` semantics across Terminal, JSON, and SARIF 2.1.0 (`src/core/engine/scanEngine.ts`, reporters).

### Performance
- **Path Resolution & Git Root Memoization**: Cached verified root/parent directory realpaths in `PathResolutionCache` and memoized `.git` root discovery per directory in `inspectGitContext`, cutting `lstat`/`existsSync` overhead by >70% (`src/utils/filesystem/safeFs.ts`, `src/utils/git/gitContext.ts`).
- **Batched Directory Traversal & Bounded AST Reuse**: Batched `lstat` calls (`batchSize = 16`) in `walkFilesSafe`, cached immutable Babel `ParserPlugin[]` arrays, and added a bounded per-scan `ScanSharedCache` (`maxAstCacheEntries = 256`, cleared in `finally`) shared between `EnvironmentScanner` and `SastScanner` (`src/core/engine/scanEngine.ts`, `src/scanners/sast/parser/astParser.ts`, `src/scanners/environment/analyzers/variableUsageAnalyzer.ts`).

### CLI & Compatibility
- **Strict Configuration Validation**: Rejects unknown top-level/nested keys (e.g., case typos like `scannerTimeoutMS`), wrong primitive types, non-integers, and out-of-range values with exact key paths.
- **`.securetrailignore` Glob & Negation Semantics**: Supports `*.js`, `**/*.js`, `sub/`, `/a.js`, `!important.js`, `!dir/`, spaces, Unicode, and `CRLF`/`LF` independently of `.gitignore`.

## Installation & Upgrade

```bash
# Global install / upgrade
npm install -g securetrail@1.2.1

# Or run directly with npx
npx securetrail@1.2.1 scan .
```

## Supported Node.js Versions

- **Node.js `>=20.0.0`** (tested locally on Windows `win32 x64` with `Node v24.5.0`; CI matrix targets `ubuntu-latest` Node 20/22 and `windows-latest` Node 20).

## Benchmark Methodology & Results (Windows `win32 x64`, Node `v24.5.0`)

Measured with `scripts/bench-stage-c.js` (1 warm-up; 5 iterations for 100/1,000 files; 3 iterations for 5,000 files; `Intel(R) Core(TM) Ultra 5 125H`, 18 logical CPUs, 15,801 MB RAM):
- **100 files (`All`)**: `1,409 ms` → **`500 ms`** (**2.82x faster**)
- **1,000 files (`Secrets`)**: `6,532 ms` → **`2,416 ms`** (**2.70x faster**)
- **1,000 files (`Environment`)**: `4,902 ms` → **`2,505 ms`** (**1.96x faster**)
- **1,000 files (`SAST`)**: `4,995 ms` → **`2,728 ms`** (**1.83x faster**)
- **1,000 files (`All`)**: `17,838 ms` → **`6,327 ms`** (**2.82x faster**; max event-loop delay `4,247 ms` → `223 ms`)
- **5,000 files (`Secrets`)**: `42,860 ms` (`timedOut` at 30s) → **`12,429 ms`** (`success`, complete)
- **5,000 files (`All`, `concurrency=4`)**: **`31,615 ms`** (`20,468 ms` in controlled no-minified-file fixture; zero timeouts)

*(Linux and macOS benchmarks were not executed locally.)*

## Known Limitations

- `.securetrailignore` does not implement character classes (`[a-z]`), brace expansion (`{a,b}`), or backslash-escaped `#`/`!`.
- Single-line secrets exceeding the `2,048`-char overlap window (or lines exceeding `1,024` chunks / `~6.29M` chars) are bounded by chunk limits and emit `LINE_SCAN_TRUNCATED` (`partial` coverage).
- `SastScanner` intentionally skips likely minified single-line files (`<= 3` lines with a line > `4,096` chars) and marks coverage `partial` (`SAST_BUDGET_EXCEEDED`).
- For `.vue`, `.svelte`, and `.astro` files, `SastScanner` extracts and analyzes embedded `<script>` / frontmatter blocks with exact line/column preservation while marking template markup unanalyzed (`SAST_TEMPLATE_NOT_ANALYZED`, `partial` coverage).
- Candidate commit `8360cd1` passed GitHub Actions CI (`ubuntu-latest` Node 20/22, `windows-latest` Node 20, SARIF self-scan) and online `npm audit --omit=dev` (`0` vulnerabilities); subsequent M12.3 fixes require re-running CI upon push authorization.
