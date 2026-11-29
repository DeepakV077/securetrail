# SecureTrail M12.2 Stage B — Strict Configuration Schema

`loadScanConfig` in `src/core/config/configLoader.ts` enforces strict validation for `.securetrailrc.json`, `securetrail.config.json`, explicit `--config` files, and programmatic overrides.

## Security & Integrity Rules

1. **Prototype-Pollution Protection**: Recursively rejects `__proto__`, `prototype`, and `constructor` at any nesting depth or array element with `ConfigError`.
2. **Strict Key Allowlists**: Rejects unknown top-level keys (including case typos such as `scannerTimeoutMS`) and unknown nested keys inside `environment`, `dependencies`, `sast`, and `risk`.
3. **Strict Primitive & Range Checks**:
   - Booleans must be actual `boolean` values (e.g. `"false"` is rejected).
   - Integer fields (`maxFileSizeBytes`, `maxFiles`, `concurrency`, `scannerTimeoutMs`, `dependencies.timeoutMs`, `dependencies.cacheTtlMs`, `dependencies.maxConcurrency`, `sast.maxAstNodes`, `sast.maxAstDepth`, `sast.maxAnalysisTimeMsPerFile`, `sast.maxCallDepth`, `risk.analysis.*`, `risk.attackChains.*`) require finite integers within documented bounds.
   - Enumerations (`scanners`, `failOnSeverity`, `sast.languages`, `sast.confidenceThreshold`, `sast.enabledCategories`, `dependencies.provider`, `risk.minPriority`) must match valid members.
4. **No Secret Echoing**: Validation error messages report the invalid key path and expected type/range without echoing `allowlist` entries or sensitive values.
