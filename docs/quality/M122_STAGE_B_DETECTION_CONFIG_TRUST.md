# SecureTrail M12.2 Stage B — Detection and Configuration Trust

## Summary

Stage B hardens SecureTrail's file decoding, secret detection coverage, strict configuration validation, `.securetrailignore` glob/negation handling, and scan coverage transparency.

## Implemented Workstreams

- **B1 — Encoding, BOM & Binary Classification** (`src/utils/filesystem/fileClassifier.ts`, `src/utils/filesystem/safeFs.ts`, `src/scanners/secrets/scanner.ts`):
  - Decodes UTF-8, UTF-8 BOM (`EF BB BF`), UTF-16 LE BOM (`FF FE`), and UTF-16 BE BOM (`FE FF`).
  - Prevents UTF-16 BOM text files from being misclassified as binary due to NUL bytes.
  - Emits `UNSUPPORTED_ENCODING` (marking the scan partial) for truncated UTF-16 byte streams and `BINARY_FILE_SKIPPED` for binary NUL/magic-byte files.
  - Normalizes `CRLF`, `LF`, and `CR`-only line splitting in `SecretScanner`.

- **B2 — Long-Line & Large-Content Secret Detection** (`src/scanners/secrets/utils/regexSafety.ts`, detectors):
  - Replaces silent `line.length > MAX_LINE_SCAN_LENGTH` skipping with bounded overlapping chunk scanning (`forEachLineChunk`, chunk size 4,096 chars, overlap 512 chars, max 1,024 chunks per line).
  - Deduplicates matches across chunk overlaps by `(ruleId, startLine, startColumn, matchedValue)`.
  - Emits `LINE_SCAN_TRUNCATED` and marks the scan partial if a single line exceeds the chunk cap.

- **B3 — `.env export` & Environment Assignment Detection** (`src/scanners/secrets/detectors/genericDetector.ts`):
  - Supports `export KEY=VALUE` with arbitrary whitespace, single/double/multiline quotes, unquoted inline `#` comments, and template variable skipping (`${VAR}` / `$VAR`).
  - Preserves placeholder suppression via `contextAnalyzer.ts` without blanket low-entropy suppression.

- **B4 — YAML Secret Detection** (`src/scanners/secrets/detectors/genericDetector.ts`, `src/scanners/secrets/scanner.ts`):
  - Detects quoted and unquoted YAML scalar secrets across nested mappings and list items (`- password: ...`), stripping inline comments and ignoring comments/booleans/null/template expressions.

- **B5 — Strict Configuration Schema Validation** (`src/core/config/configLoader.ts`):
  - See [M122_STAGE_B_CONFIG_SCHEMA.md](./M122_STAGE_B_CONFIG_SCHEMA.md).

- **B6 — `.securetrailignore` Correctness** (`src/utils/ignoreConfig.ts`, `src/utils/filesystem/safeFs.ts`):
  - Supports `*.js`, `**/*.js`, `sub/`, `/a.js`, `!important.js`, `!important-directory/`, spaces, Unicode, and `CRLF`/`LF` line endings.
  - Rejects `..` root-escape patterns with `INVALID_IGNORE_PATTERN` diagnostics.
  - Remains independent from `.gitignore`.

- **B7 — Exclusion & Coverage Transparency** (`src/core/engine/scanContext.ts`, `src/core/engine/scanEngine.ts`, reporters):
  - See [M122_STAGE_B_COVERAGE_SEMANTICS.md](./M122_STAGE_B_COVERAGE_SEMANTICS.md).
