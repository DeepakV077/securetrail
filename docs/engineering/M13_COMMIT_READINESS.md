# M13 owner review

The candidate is the working tree at `a149f9f`, package version 1.2.1. It contains the earlier M13.3 detection changes and the M13.4 through M13.7 work listed in the [implementation ledger](IMPLEMENTATION_STATUS.md). Hosted verification is pending owner approval of a reviewed Git revision.

## Trust and compatibility review

- Normal repositories and conventional linked worktrees are supported. The linked-worktree exception requires the standard directory layout, a common-directory pointer to its enclosing `.git`, and a backlink to the exact scanned worktree marker. This permits history reads from the linked worktree's external common directory. Reciprocal pointers can be forged when an attacker can write both locations.
- Standalone external Git directories, arbitrary common-directory pointers, configuration includes, object alternates, and links in inspected Git metadata are rejected. Metadata inspection is bounded to 100,000 entries. Local Git can still encounter path replacement after preflight. Filesystem reads and report publication also retain path races on concurrently writable directories.
- Without overwrite, simultaneous writers use an exclusive hard link and one writer wins atomically. With overwrite, the writer uses a same-directory rename. A filesystem without hard-link support cannot publish in no-overwrite mode. The report path and its ancestors should be writable only by trusted processes when publication and upload must bind to a specific invocation.
- The Action preserves legacy check mode and its published exit codes. Unified scans default to strict coverage in the Action. The Action now validates booleans and checks reports against the official SARIF schema before upload.
- Built-in scanner coverage uses sets of observed file identities and keeps different scanner outcomes visible for the same file. Legacy count-only scanners retain the existing report fields. Files under pruned directories and files never discovered after an interruption have no observed identity. Offline and disabled advisory work have explicit diagnostics and fail strict mode.

## Validation dependencies and schema provenance

- `ajv` 8.20.0, `ajv-draft-04` 1.0.0 and `ajv-formats` 3.0.1 are pinned as direct development dependencies and licensed under MIT. AJV was already present at the same version in the production lockfile through `table`. The two added packages are development-only and reuse that AJV installation. The lockfile records registry tarball URLs and SHA-512 integrity metadata.
- The vendored SARIF schema matches the upstream download byte for byte. Its SHA-256 is `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`. The validator checks this hash, the vendored notices retain the OASIS attribution, and `.gitattributes` preserves its bytes across checkouts. The npm package allowlist excludes the vendor schema. [Official OASIS schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)

## Local evidence

- The local Action run covered invalid boolean and mode input, legacy success, refusal to overwrite an existing report, unified success, and strict offline dependency failure. Six cases and four exit enforcement outcomes passed.
- Strict source and live root dependency scans both exited 0 and produced valid SARIF. The sandboxed root attempt exited 1 with advisory coverage unavailable. The production audit returned 0 and zero advisories.
- The package dry run returned 0 and listed 244 files. The development validators and vendor schema were absent from the package manifest.
- The final Windows run passed 377 tests across 61 suites. Coverage was 84.13% statements, 71.83% branches, 85.34% functions and 86.73% lines, above the unchanged thresholds. The run log records exit 0. Tracked production source timestamps precede this verification, so the finalization required no duplicate full suite.
- The recovered M13.7.2 benchmark has three valid trials per build and concurrency through 10,000 files, plus four separate cancellation probes. All 60 regular scans matched expected coverage and finding fingerprints, including the mixed 100-file fixture with explicitly partial embedded-markup coverage. The 1,000-file candidate medians were 2.899 / 2.490 s and 192.6 / 193.6 MiB at concurrency 1 / 4, versus 1.360 / 1.391 s and 156.4 / 149.1 MiB on M13.2. The original 15% relative limits remain failed.
- On 2026-11-30 the owner approved the stated synthetic median runtime and peak RSS budgets only for the recorded fixtures, Windows environment, scanner settings and concurrency values 1 and 4. Both concurrency settings passed on recorded trials. Plain/mixed 100-file median runtimes were 0.393/0.451 s at concurrency 1 and 0.341/0.380 s at concurrency 4. No 100-file RSS threshold was approved; plain/mixed measured medians were 98.9/104.6 MiB at concurrency 1 and 94.8/98.5 MiB at concurrency 4. The 5,000-file concurrency-1 median runtime has about 0.54 s of headroom. This exception makes no general production performance claim and does not waive any security, detection, coverage, cancellation or fingerprint requirement.
- A single offline run on the local `src` tree analyzed 121 files completely at both concurrency settings (10.72 / 9.35 s, 317.3 / 328.7 MiB RSS); it was not a paired baseline comparison and showed event-loop maxima above 4 seconds. Do not use it as a general performance claim. See the ledger for complete per-size CPU, heap, event-loop and cancellation data.

## Owner decision

The M13.7.1 original performance gate remains open. M13.7.2 passes the local correctness and security checks, including 377 tests in 61 suites and the strict live dependency gate. The fresh paired 1,000-file trials matched coverage and fingerprints but measured about 113% / 79% higher runtime and 23% / 30% higher peak RSS than M13.2 at concurrency 1 / 4. Both exceed the 15% limits. See the [implementation ledger](IMPLEMENTATION_STATUS.md) for the complete benchmark evidence and acquisition policy.

M13.7.2 coalesces overlapping environment and SAST acquisitions and passes local verification with 377 tests across 61 suites. The original 15% relative performance gate remains **unmet**. On 2026-11-30 the owner approved the absolute synthetic budgets above as a scoped exception for the recorded fixture, environment, scanner configuration and concurrency settings. The exception does not extend to real repositories or alter other requirements. The local source-only run was unpaired and event-loop stalls remain material. Review the per-file source observation policy, linked-worktree exception and residual filesystem race limits before authorizing a commit.

### Follow-up debt

- Profile synchronous parser stalls; investigate bounded worker isolation, event-loop responsiveness, and cancellation from request through abort dispatch.
- Investigate compact cross-module summaries, early AST release and bounded graph-analysis memory while preserving analysis semantics.
- Establish paired, coverage-equivalent benchmarks for representative JS/TS repositories, monorepos, embedded scripts, large files and mixed ecosystems.
- Retain the documented portable filesystem replacement races, linked-worktree reciprocal-pointer trust assumptions, and non-atomic repository snapshot semantics.

Hosted verification requires a separately owner-approved revision and push. The hosted checks include the nine-job Windows, macOS and Linux matrix for Node 20, 22 and 24, the source and dependency gates, and SARIF upload. The original 15% relative thresholds remain recorded as unmet; this owner-approved exception is only for the listed synthetic absolute budgets. Do not mark hosted verification passed before those workflows produce evidence.

## M13.7.2 finalization recovery

- Verified HEAD `a149f9f`, package version `1.2.1`, 50 modified tracked files, 25 untracked paths, no staged changes, and no matching benchmark process. Existing work and generated coverage output remain in place.
- Recovered the valid 10,000-file artifact in place; no trials were duplicated. There are 60 regular scan results across plain 100, 1,000, 5,000, 10,000 and mixed 100-file fixtures, plus four 1,000-file cancellation probes. The 10,000-file samples matched 10,000 discovered/analyzed files and the expected finding fingerprint for both builds and concurrency values.
- Confirmed all 121 source files predate the final Jest log. The 377-test, 61-suite verification remains applicable. `git diff --check` after this documentation update exited 0. No source changes were made during finalization.
- **Readiness:** the Phase A local gate is accepted under the owner-approved scoped exception; the original relative performance target remains unmet. Hosted CI is unrun and requires a separately approved commit and push. No commit, staging or push is authorized by this record. M14 remains queued.

## Working-tree audit and proposed commit plan

### Inventory and exclusions

- Before the final staging safeguard, the working tree matched the recovered state: 50 modified tracked files: 38 production TypeScript files, 7 modified regression tests, 2 package manifests, 2 CI/Action files, and 1 README. There were 25 untracked entries in compact `git status` output; recursively this was 27 non-coverage files plus 170 generated coverage files (5.9 MiB). No paths were staged and no deleted tracked files were found.
- The audit found `.gitignore` did not exclude generated coverage output. Added the single `coverage/` ignore rule; coverage files remain on disk and are not staged. Current commit preparation therefore includes this additional intentional `.gitignore` change.
- New files to include by purpose: 11 production TypeScript modules, 6 regression test files, 2 vendored SARIF schema/notice files, `.gitattributes`, 3 benchmark/validation scripts, 3 engineering documents, and root `AGENTS.md`.
- Exclude the entire generated `coverage/` tree. Do not delete it automatically. Benchmark JSONL evidence is under Windows TEMP, outside the worktree; benchmark fixture directories were cleaned by the harness. No raw source snapshots, SARIF outputs, CPU profiles, heap profiles or snapshot files are present in the worktree.
- A high-confidence credential-pattern sweep over changed and untracked non-coverage files found no AWS/GitHub/Slack token or private-key markers. A machine-specific path sweep found no developer profile, workspace absolute path or TEMP path. The earlier strict source self-scan passed. Keep synthetic credential values in regression fixtures as test data and review them as synthetic during staging.
- The opt-in performance counters exist only in `scripts/bench-m13-counters.js`; production `src/` does not reference `SECURETRAIL_M13_COUNTERS`. `package.json` keeps AJV and its format/draft adapters in development dependencies. The package allowlist contains compiled output, the report schema, README and LICENSE; it excludes tests, benchmark scripts and the vendored SARIF schema. The recorded dry run contained 246 entries.
- `package.json` version and export map are unchanged. Type changes are additive (coverage and diagnostics, optional fields, and additional dependency ecosystems); no intended breaking public API or CLI default change was identified. No package version change is present.

### Reviewable commit sequence (proposal only)

The initial six-group proposal combined filesystem trust and exact outcomes in separate commits. Review found `safeFs.ts` imports the `FileOutcomeRecord` contract from `fileCoverage.ts`, so those groups cannot produce a buildable intermediate revision. Combine them into one foundation commit, reducing the sequence to five commits.

1. **`feat(core): secure filesystem boundaries and exact scan outcomes`** — `src/utils/filesystem/{fileClassifier,safeFs}.ts`, `src/utils/git/{gitContext,gitMetadata}.ts`, `src/utils/{globMatcher,ignoreConfig,projectIgnoreFile}.ts`, `src/core/{config/configLoader,workspace/projectDiscovery}.ts`, `src/core/engine/{fileCoverage,scanContext,scanEngine,sourceAcquisition}.ts`, and the trust-boundary readers in `src/{analyzer,frameworks/detector,parser/envFileParser}.ts` plus `src/scanners/dependencies/parsers/pnpmLockParser.ts`. Include `tests/integration/{m121HardeningAndPerf,m134RepositoryReadTrust,m136FileOutcomes}.test.ts` and `tests/unit/{globMatcher,sourceAcquisition}.test.ts`. These additional files are required by the mixed trust regression suite; shared types and read/discovery boundaries land together.
2. **`feat(scanner): expand detection and dependency inventory`** — remaining scanner/analyzer changes under `src/analyzer.ts`, `src/frameworks`, `src/parser`, `src/scanner`, and `src/scanners`; include `tests/integration/dependencyScanner.test.ts`, `tests/integration/m123VueSvelteAstroAndAccuracy.test.ts`, and new `tests/integration/m133AccuracyBenchmark.test.ts` and `tests/unit/m133AdvancedDetection.test.ts`. This depends on the filesystem and engine contracts above.
3. **`feat(ci): validate complete reports and SARIF publication`** — `src/cli.ts`, `src/reporting/outputWriter.ts`, `src/types.ts`, `action.yml`, `.github/workflows/securetrail.yml`, `package.json`, `package-lock.json`, `schemas/vendor/{sarif-schema-2.1.0.json,SARIF-NOTICE.txt}`, `.gitattributes`, `scripts/validate-ci-sarif.js`; include `tests/integration/cicdAndPackage.test.ts`, `tests/unit/jsonReporter.test.ts`, `tests/unit/m1323ExecutionAndVersion.test.ts`, and `tests/unit/reportingEngineAndWriter.test.ts`. The dev-only validators and vendored schema remain outside the npm package.
4. **`test(perf): add reproducible M13 benchmark tooling`** — `scripts/bench-m13.js` and `scripts/bench-m13-counters.js`. These scripts are opt-in and not package contents.
5. **`docs: record Phase A evidence and operating limits`** — `.gitignore`, `README.md`, `AGENTS.md`, and `docs/engineering/{MATURITY_ROADMAP,IMPLEMENTATION_STATUS,M13_COMMIT_READINESS}.md`. Keep generated `coverage/` excluded from every group.

The grouping is proposed, not staged. Before commit authorization, review the entire staged diff against this inventory, confirm the coverage exclusion, run `git diff --cached --check`, and ensure the approved owner exception text stays paired with the failed original relative-gate results.
