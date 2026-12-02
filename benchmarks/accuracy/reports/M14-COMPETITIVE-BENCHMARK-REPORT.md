# SecureTrail M14 Competitive Benchmark Completion Report

- **Date:** 2026-12-02
- **Target Version:** `1.2.1` (baseline commit `53fa2585abf217af09d692d61ef486330106b2f6`)
- **Environment:** Windows 11 (`win32` / `x64`), Node.js `v24.5.0`, Intel Core Ultra 5 125H (18 logical CPUs), 15.4 GiB RAM

---

## 1. Reconciled Scenario & Finding Totals (Stage A)

### Frozen Primary Corpus (`benchmarks/accuracy/manifest/v1.json`)
- **Manifest SHA-256:** `ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3` (frozen, unchanged)
- **Total Scenarios:** **200** (`60` secrets, `60` SAST, `40` dependencies, `40` environment; `160` development, `40` visible held-out)
- **Preserved Raw SecureTrail Run (`securetrail-v1-final2-results.json`):**

| Partition / Counter | Raw Final2 Report (Legacy `metrics()`) | Reconciled Stage A Report (`securetrail-v1-reconciled-report.*`) | Explanation |
|---|---:|---:|---|
| Total Scenarios | 200 | **200** | `179 completed + 12 incomplete + 9 unsupported = 200` |
| Completed Positive Scenarios | — | **111** | `110` with 1 expected finding + `1` (`sec-duplicate-occurrences`) with 2 expected findings = **112 expected findings** |
| Completed Negative Scenarios | 68 | **68** | `64 TN + 4 negativeScenariosWithFalsePositive` (`5` FP findings across those 4 scenarios) |
| Incomplete Scenarios | 12 | **12** | `10` positive + `2` negative (`dep-pnpm-patched-v6`, `dep-pnpm-patched-v9`) |
| Unsupported Scenarios | 9 | **9** | `3` positive + `6` negative (`sec-runtime-fragment-construction`, 5 prototype pollution, 2 mutable dep, 1 dynamic env) |
| **True Positives (TP)** | 68 | **66** (completed) + **2** (incomplete) | Legacy `metrics()` mixed `2` partial-run TPs (`dep-pypi-advisory-partial-response`, `sast-path-traversal-svelte-server-route`) into primary TP while assigning `0` FN to incomplete runs |
| **False Positives (FP)** | 10 | **8** (completed) + **2** (incomplete) | Legacy `metrics()` mixed `2` partial-run FPs (`dep-npm-unresolved-range`, `sast-server-side-request-forgery-astro-frontmatter-url`) into primary FP |
| **False Negatives (FN)** | 46 | **46** | Exact match to `expectedFindingsCompleted (112) - completedTP (66) = 46` |
| **True Negatives (TN)** | 64 | **64** | Exact match to `negativeScenariosCompleted (68) - negativeScenariosWithFalsePositive (4) = 64` |
| **Out-of-Scope Findings** | 84 | **84** | `23` dependency collateral + `61` environment collateral |

### Reconciliation of 200 Scenarios vs. "201" Outcomes
- **Exact Scenario Partition:** `111 completedPos + 68 completedNeg + 12 incomplete + 9 unsupported = 200 scenarios`.
- **Why "201" appeared:** Counting expected findings in completed positive scenarios (`66 completedTP + 46 FN = 112`, +1 due to `sec-duplicate-occurrences` having 2 expected findings in 1 scenario) + completed negative scenarios (`64 TN + 4 FP-scenarios = 68`) + `12 incomplete` + `9 unsupported` = **`201`**, whereas mixing raw `68 TP + 10 FP + 46 FN + 64 TN + 12 incomplete + 9 unsupported = 209` mixes finding-level counts (`TP/FP/FN`) with scenario-level counts (`TN/incomplete/unsupported`).
- **Evaluator Defects Identified & Fixed in `benchmarks/accuracy/evaluator/index.js`:**
  1. **Incomplete-Run Asymmetry (`metrics()`):** Previously summed `TP` and `FP` from `incomplete` runs into primary `truePositives`/`falsePositives` while setting `FN=0` and skipping `TN` on non-completed runs. Fixed to score `truePositives`, `falsePositives`, `falseNegatives`, and `trueNegatives` strictly on `completed` scenarios while explicitly reporting `incompleteTruePositives`, `incompleteFalsePositives`, `rawTruePositives`, `rawFalsePositives`, and full scenario reconciliation counts.
  2. **Exact-Array Advisory Matching (`matchesFinding()`):** Previously required exact `JSON.stringify(observed.advisoryIds) === JSON.stringify(label.advisoryIds)`, which breaks when real tools (Trivy vs OSV-Scanner) emit overlapping CVE/GHSA/PYSEC/GO alias subsets or supersets. Fixed to match on canonical normalized advisory ID **overlap** (`some(...)`), with exact-match preference tie-breaking in one-to-one assignment.
  3. **Missing Split & Reconciliation Reporting:** Added `bySplit` (`development` vs `held-out`) and explicit scenario/finding reconciliation totals to JSON and Markdown reports.
  4. **Original Raw Reports Preserved:** `securetrail-v1-report*`, `securetrail-v1-final-report*`, and `securetrail-v1-final2-report*` were preserved byte-for-byte untouched.

---

## 2. Verified Manifests & Ground-Truth Methodology

| Artifact | Purpose | Scenario Count | SHA-256 |
|---|---|---:|---|
| `benchmarks/accuracy/manifest/v1.json` | Frozen primary multi-domain corpus (`secrets`, `sast`, `dependencies`, `environment`) | 200 (160 dev / 40 visible held-out) | `ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3` |
| `benchmarks/accuracy/advisory-snapshot/v1.json` | Synthetic OSV-shaped snapshot (plumbing / SecureTrail-only `dep-*` cases) | 35 records | `f594cd1e2febcc0fdabc24c2b7a741c85a302f67fc03f3933ed463e01f03ffe6` |
| `benchmarks/accuracy/manifest/authentic-deps-v1.json` | Curated real-CVE dependency benchmark across npm, yarn, pnpm, PyPI, Go | 20 (16 dev / 4 visible held-out) | `e2a14f3e1cb21ecad8a72b753ea53b6052bb407d36f2489e5e56debafb3f0c64` |
| `benchmarks/accuracy/advisory-snapshot/authentic-osv-v1.json` | Verbatim authentic OSV JSON records extracted from official `all.zip` archives (`CC-BY-4.0`) | 9 CVE/GHSA/GO/PYSEC records | `3093dddb7da01061c0d0a3666b7086b75bd2d496c585d4eed7a3ec4c693eb692` |

**Exact Rate Denominators (`metrics()`):**
- `Precision` = `TP / (TP + FP)` (over `completed` supported scenarios; `null` if `TP + FP = 0`)
- `Recall` = `TP / (TP + FN)` (over `completed` supported scenarios; `null` if `TP + FN = 0`)
- `F1` = `2 * TP / (2 * TP + FP + FN)` (`null` if denominator = `0`)
- `False Positive Rate` = `negativeScenariosWithFalsePositive / negativeScenariosCompleted`
- `Supported Scenario Coverage` = `completedScenarios / supportedScenarios`
- `Execution Completeness` = `completedScenarios / runnableScenarios`

---

## 3. Reproducible Competitor & Advisory Acquisition (Stages C & D)

All competitor binaries, rule sets, and advisory caches are isolated outside the repository and npm package at `%USERPROFILE%\.cache\securetrail-m14-tools`:

| Tool / Artifact | Version / Pin | License | Official Origin | Verified SHA-256 |
|---|---|---|---|---|
| **Gitleaks** | `8.30.1` | `MIT` | `github.com/gitleaks/gitleaks/releases/tag/v8.30.1` | Zip `d29144de...`, Exe `17157e2ee8b76fc8b1d8bee607a250e34b8a8023c8bc81822d4b5ee4d78fcb7c` (verified vs `checksums.txt`) |
| **Semgrep CE** | `1.187.0` | `LGPL-2.1` | `pypi.org/pypi/semgrep/1.187.0` (`win_amd64` wheel) | Wheel `fc28bd9430e042299aab11315839732fca10786acae34b9f2c9cc6ad3b0dda0a` |
| **njsscan Semgrep Rules** | `7cf982f07d1b` (100 rules) | `LGPL-3.0` | `github.com/ajinabraham/njsscan` | Tarball `db42b5e96642bf7d1e12737720a0899f54ed7372ca67cbf657c896aef27058bf` |
| **Trivy** | `0.76.2` | `Apache-2.0` | `github.com/aquasecurity/trivy/releases/tag/v0.76.2` | Zip `691f737a...`, Exe `dd07adf881a72b54d1a922191d62fa939938df2155be85a727da93b67b24e617` (verified vs `checksums.txt`) |
| **Trivy Vulnerability DB** | `SchemaVersion: 2` (`2026-12-02T01:05:16Z`) | `Apache-2.0` / NVD / GHSA | `mirror.gcr.io/aquasecurity/trivy-db:2` | `trivy.db` `15f1969dcc0ad1feed136c684b11da83868965c7f7145f5bc49f82caf29198c9` |
| **OSV-Scanner** | `2.7.1` | `Apache-2.0` | `github.com/google/osv-scanner/releases/tag/v2.7.1` | Exe `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` (verified vs `osv-scanner_SHA256SUMS`) |
| **OSV Offline Archives** | `2026-12-02` | `CC-BY-4.0` | `osv-vulnerabilities.storage.googleapis.com/{Go,npm,PyPI}/all.zip` | Go `2f3a2e6c...`, npm `95f8a4b2...`, PyPI `00146175...` |

> [!NOTE]
> Proprietary/source-restricted Semgrep rule registries (`semgrep/semgrep-rules` under Semgrep Rules License v1.0 and `opengrep/opengrep-rules` under Commons Clause) were intentionally excluded; only OSI-licensed `njsscan` (`LGPL-3.0`) rules were used.

---

## 4. Supported Capability Matrix

| Scanner Domain | SecureTrail `1.2.1` | Gitleaks `8.30.1` | Semgrep CE `1.187.0` (`njsscan`) | Trivy `0.76.2` | OSV-Scanner `2.7.1` |
|---|---|---|---|---|---|
| **Secrets** (`v1.json`, 60 cases) | ✅ (59 runnable, 1 unsup) | ✅ (59 runnable, 1 unsup) | Out of comparison scope | ✅ (59 runnable, 1 unsup) | ❌ Not supported |
| **SAST JS/TS** (`v1.json`, 60 cases) | ✅ (55 runnable, 5 unsup) | ❌ Not supported | ✅ (55 runnable, 5 unsup) | ❌ Not supported | ❌ Not supported |
| **Dependencies** (`authentic-deps-v1.json`, 20 cases) | ✅ (20 runnable; 2 pnpm incomplete) | ❌ Not supported | ❌ Not supported | ✅ (20 runnable) | ✅ (20 runnable) |
| **Dependencies** (`v1.json`, synthetic `fixture-*`) | ✅ (synthetic snapshot) | ❌ Not supported | ❌ Not supported | Excluded (synthetic pkg names) | Excluded (synthetic pkg names) |
| **Environment** (`v1.json`, 40 cases) | ✅ (39 runnable, 1 unsup) | ❌ Not supported | ❌ Not supported | Not tested in pinned config | ❌ Not supported |

---

## 5. Competitive Accuracy Results (Stage E)

### 5A. Secrets — Frozen Corpus `v1.json` (60 scenarios: 59 supported, 1 unsupported)

| Tool | Split | TP | FP | FN | TN | Precision | Recall | F1 | Coverage |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **SecureTrail 1.2.1** | **All (59 supp)** | 13 | 3 | 24 | 21 | 81.3% | 35.1% | 49.1% | 100.0% |
| SecureTrail 1.2.1 | Development (47 supp) | 11 | 2 | 18 | 17 | 84.6% | 37.9% | 52.4% | 100.0% |
| SecureTrail 1.2.1 | Visible Held-Out (12 supp) | 2 | 1 | 6 | 4 | 66.7% | 25.0% | 36.4% | 100.0% |
| **Gitleaks 8.30.1** | **All (59 supp)** | 7 | 0 | 30 | 23 | **100.0%** | 18.9% | 31.8% | 100.0% |
| Gitleaks 8.30.1 | Development (47 supp) | 5 | 0 | 24 | 19 | 100.0% | 17.2% | 29.4% | 100.0% |
| Gitleaks 8.30.1 | Visible Held-Out (12 supp) | 2 | 0 | 6 | 4 | 100.0% | 25.0% | 40.0% | 100.0% |
| **Trivy 0.76.2 (secret)** | **All (59 supp)** | 4 | 0 | 33 | 23 | **100.0%** | 10.8% | 19.5% | 100.0% |
| Trivy 0.76.2 (secret) | Development (47 supp) | 3 | 0 | 26 | 19 | 100.0% | 10.3% | 18.8% | 100.0% |
| Trivy 0.76.2 (secret) | Visible Held-Out (12 supp) | 1 | 0 | 7 | 4 | 100.0% | 12.5% | 22.2% | 100.0% |

> [!IMPORTANT]
> **Fairness Caveat:** `v1.json` secret positives contain synthetic zero-padded strings (`ghp_SYNTHETIC0000...`, `xoxb-SYNTHETIC-0000...`, `AKIAIOSYNTHETIC0001` at 19 chars instead of 20) that fail Gitleaks/Trivy entropy gates and `SYNTHETIC`/`EXAMPLE` stopword filters. Gitleaks and Trivy both achieved **100% precision (0 FP)** on all 23 negative controls, whereas SecureTrail emitted 3 FPs (`sec-example-domain-uri` and 2x `sec-multiline-doc-placeholder`).

### 5B. SAST — Frozen Corpus `v1.json` (60 scenarios: 55 supported, 5 unsupported prototype-pollution)

| Tool | Split | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Incomplete Findings |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **SecureTrail 1.2.1** | **All (55 supp)** | 26 | 2 | 3 | 20 | **92.9%** | **89.7%** | **91.2%** | 92.7% (4 inc) | 1 TP (`svelte`), 1 FP (`astro`) |
| SecureTrail 1.2.1 | Development (44 supp) | 18 | 1 | 2 | 19 | 94.7% | 90.0% | 92.3% | 90.9% (4 inc) | 1 TP, 1 FP |
| SecureTrail 1.2.1 | Visible Held-Out (11 supp) | 8 | 1 | 1 | 1 | 88.9% | 88.9% | 88.9% | 100.0% | 0 |
| **Semgrep CE 1.187.0 (`njsscan`)** | **All (55 supp)** | 6 | 2 | 27 | 20 | 75.0% | 18.2% | 29.3% | 100.0% | 0 |
| Semgrep CE 1.187.0 (`njsscan`) | Development (44 supp) | 3 | 2 | 19 | 20 | 60.0% | 13.6% | 22.2% | 100.0% | 0 |
| Semgrep CE 1.187.0 (`njsscan`) | Visible Held-Out (11 supp) | 3 | 0 | 8 | 0 | 100.0% | 27.3% | 42.9% | 100.0% | 0 |

> [!NOTE]
> **Scope Context:** `njsscan` (`LGPL-3.0`) matches Express-coupled route/package signatures (e.g. `app.get(..., (req, res) => ...)` and `express_open_redirect`) rather than standalone helper functions (`function h(req) { return db.query(...); }`). Both SecureTrail and Semgrep (`njsscan`) flagged `sast-unsafe-redirect-allowlisted-redirect` as a false positive.

### 5C. Dependencies — Authentic OSV Corpus `authentic-deps-v1.json` (20 scenarios: 11 vulnerable, 9 clean)

| Tool | Split | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Incomplete |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **OSV-Scanner 2.7.1** (`all.zip`) | **All (20)** | **11** | **0** | **0** | **9** | **100.0%** | **100.0%** | **100.0%** | **100.0%** | 0 |
| **Trivy 0.76.2** (`trivy-db:2`) | **All (20)** | 9 | **0** | 2 | **9** | **100.0%** | 81.8% | 90.0% | **100.0%** | 0 |
| **SecureTrail 1.2.1** (`authentic-osv-v1`) | **All (20)** | 9 | 1 | 1 | 8 | 90.0% | 90.0% | 90.0% | 90.0% | 2 (`pnpm`) |

- **OSV-Scanner 2.7.1:** 100% precision and 100% recall across npm v1/v2/v3, transitive, `devDependencies`, workspace, Yarn, pnpm v9, PyPI, and Go (when run standalone with `120s` timeout; note earlier concurrent run hit 6 `TOOL_TIMEOUT`s at `60s` due to `npm/all.zip` 223 MB load overhead).
- **Trivy 0.76.2:** 0 FPs, 2 FNs (`auth-npm-semver-dev` because default Trivy omits `"dev": true` packages; `auth-pnpm-semver-vuln` on minimal `pnpm-lock.yaml` v9 fixture).
- **SecureTrail 1.2.1:** 2 `incomplete` (`auth-pnpm-semver-vuln`, `auth-pnpm-semver-clean` -> `SCANNER_COVERAGE_INCOMPLETE`), 1 FN (`auth-npm-json5-workspace`), 1 duplicate FP (`auth-npm-minimist-transitive`).

### 5D. Dependencies & Environment — SecureTrail-Only Partitions on `v1.json`
- **Dependencies (`v1.json`, synthetic `v1` snapshot):** 16 TP, 1 FP, 3 FN, 11 TN on 30 completed runs (Precision 94.1%, Recall 84.2%, F1 88.9%, Coverage 78.9%), plus 1 incomplete TP (`dep-pypi-advisory-partial-response`), 1 incomplete FP (`dep-npm-unresolved-range`), 6 incomplete `pnpm` scenarios, and 2 unsupported (`go-local-replace`, `python-vcs`). Competitor tools were excluded from synthetic `fixture-*` scoring.
- **Environment (`v1.json`, 39 supported, 1 unsupported):** 11 TP, 2 FP, 16 FN, 12 TN (Precision 84.6%, Recall 40.7%, F1 55.0%, Coverage 100.0%).

---

## 6. Out-of-Scope Findings Disposition (All 84 Findings in `v1.json`)

| Scanner | Scenario `evaluationCategory` | Emitted Collateral Category | Count | Root Cause |
|---|---|---|---:|---|
| `dependencies` | `known-vulnerability` | `remediation-availability` (`DEP-006`) | 17 | SecureTrail emits an upgrade suggestion alongside every fixed-version vulnerability |
| `dependencies` | `known-vulnerability` | `unresolved-version` (`DEP-009`) | 6 | Emitted on the 6 `pnpm-lock.yaml` scenarios alongside `SCANNER_COVERAGE_INCOMPLETE` |
| `environment` | Other `ENV-*` rule | `env-001` (`EnvFileNotGitignored`) | 19 | `.env` fixtures without `.gitignore` triggered `ENV-001` |
| `environment` | Other `ENV-*` rule | `env-006` (`MissingEnvTemplateStrategy`) | 26 | `.env` fixtures without `.env.example` triggered `ENV-006` |
| `environment` | Other `ENV-*` rule | `env-020` (Unused env/example variable) | 14 | Keys in `.env` / `.env.example` unused in minimal fixture snippet |
| `environment` | `env-022` / `env-019` | `env-019` / `env-022` | 2 | Cross-triggered contract rules on contract-drift fixtures |
| **Total** | | | **84** | All 84 are legitimate secondary rule hits outside each scenario's single evaluated category |

---

## 7. Paired Performance Results (Stage F)

Measured via sequential isolated child processes (`3` trials per tool/workload: Trial 1 = cold, Trials 2–3 = warm) in `benchmarks/accuracy/reports/paired-performance-v1.json`:

| Workload | Tool | Median Wall (ms) | Range (min–max ms) | Median CPU (ms) | Median Peak RSS (MiB) | Files / Findings |
|---|---|---:|---:|---:|---:|---|
| **Startup: Secrets (1 file)** | SecureTrail 1.2.1 | 639.0 | 604–1,404 | 406.3 | 74.8 | 1 file / 0 findings |
| | Gitleaks 8.30.1 | 738.2 | 645–820 | 468.8 | 58.7 | — / 0 findings |
| | Trivy 0.76.2 (secret) | 411.6 | 409–602 | 171.9 | 67.6 | — / 0 findings |
| **Secrets (100 mixed TS)** | SecureTrail 1.2.1 | 912.4 | 806–1,092 | 609.4 | 90.8 | 100 files / 0 findings |
| | Gitleaks 8.30.1 | 695.3 | 613–1,129 | 500.0 | 61.2 | — / 2 findings |
| | Trivy 0.76.2 (secret) | 463.2 | 446–517 | 187.5 | 72.6 | — / 2 findings |
| **Startup: SAST (1 file)** | SecureTrail 1.2.1 | 662.9 | 647–881 | 468.8 | 75.7 | 1 file / 0 findings |
| | Semgrep CE 1.187.0 | 12,277.1 | 9,581–12,932 | 15.6* | 177.3** | 1 file / 0 findings |
| **SAST (100 JS files)** | SecureTrail 1.2.1 | 1,119.0 | 1,116–1,196 | 734.4 | 97.7 | 100 files / 3 findings |
| | Semgrep CE 1.187.0 | 11,165.4 | 9,177–13,760 | 15.6* | 239.4** | 100 files / 3 findings |
| **Startup: Deps (1 lock)** | SecureTrail 1.2.1 (9-rec JSON) | 1,677.9 | 1,572–1,840 | 406.3 | 75.5 | 0 findings |
| | Trivy 0.76.2 (`trivy-db:2`) | 1,478.7 | 1,080–2,195 | 171.9 | 69.4 | 0 findings |
| | OSV-Scanner 2.7.1 (`all.zip`) | 9,784.4 | 9,502–10,170 | 8,921.9 | 590.0 | 0 findings |
| **Multi-Eco Deps (npm/PyPI/Go)** | SecureTrail 1.2.1 (9-rec JSON) | 1,207.1 | 739–2,032 | 406.3 | 75.7 | 4 findings |
| | Trivy 0.76.2 (`trivy-db:2`) | 714.6 | 523–1,533 | 140.6 | 66.1 | 4 findings |
| | OSV-Scanner 2.7.1 (`all.zip`) | 12,849.7 | 12,405–13,800 | 12,078.1 | 598.9 | 4 findings |

*\*Semgrep Python parent CPU excludes `semgrep-core.exe` child CPU (`core_time` reported by Semgrep JSON was `1.20–1.72 s` on 1 file and `1.38–1.79 s` on 100 files). \*\*Semgrep Peak RSS reports `semgrep-core` `max_memory_bytes`.*

> [!WARNING]
> **M13.7 Performance Gate Preserved:** The original M13.7 relative regression target (within 15% vs M13.2 at 1,000 files) remains **FAILED** (`+113% / +79%` wall time, `+23% / +30%` Peak RSS at concurrency 1 / 4), with only the owner-approved scoped synthetic absolute budgets recorded in `docs/engineering/IMPLEMENTATION_STATUS.md`. Additionally, SecureTrail dependency timing used an in-memory 9-record subset (`authentic-osv-v1.json`) rather than Trivy's full 1.87 GB BoltDB or OSV-Scanner's 275 MB `all.zip` archives.

---

## 8. Held-Out Governance & Explicit Gate Verdicts (Stage B & Overall M14)

- **Held-Out Governance Design:**
  1. Existing 40 held-out cases in `v1.json` (and 4 in `authentic-deps-v1.json`) are **visible** in this repository and serve solely as a logical regression partition (`bySplit['held-out']`). They must never be marketed as a blind evaluation.
  2. **Blind Held-Out Protocol (Designed, Not Yet Executed):** Store blind fixtures and labels in a separate access-controlled repository/vault inaccessible during detector tuning; enforce cryptographic manifest pre-commit (`SHA-256`) prior to scanning; execute evaluation in an isolated runner that outputs aggregate metrics without exporting raw fixture strings or ground-truth labels until evaluation closure.

| M14 Gate | Verdict | Rationale |
|---|---|---|
| Stage A — Ground-Truth & Evaluator Audit | **PASS** | 200 scenarios reconciled, incomplete-run asymmetry & alias overlap fixed, 84 OOS classified, regression tests passing |
| Stage B — Visible Split Freeze & Blind Governance Design | **PARTIAL** (Blind Gate **BLOCKED**) | Visible corpus hashes frozen & split-reported; blind evaluation process specified, **Blind Held-Out Execution BLOCKED** in single-repo local session |
| Stage C — Reproducible Competitor Acquisition | **PASS** | All 4 pinned tools (`Gitleaks 8.30.1`, `Semgrep CE 1.187.0` + `njsscan`, `Trivy 0.76.2`, `OSV-Scanner 2.7.1`) verified by official SHA-256 |
| Stage D — Authentic Advisory Evidence | **PASS** | Official `trivy-db:2` and OSV `all.zip` archives verified by SHA-256 (`CC-BY-4.0`); `authentic-osv-v1.json` extracted verbatim |
| Stage E — Capability-Equivalent Scoring | **PASS** | Real offline runs completed on overlapping secrets (`v1.json`), SAST (`v1.json`), and authentic dependencies (`authentic-deps-v1.json`) |
| Stage F — Paired Performance | **PASS** (M13.7 relative target **FAIL**, scoped exception preserved) | Sequential isolated trials recorded runtime, Peak RSS, CPU, startup vs scan delta, and coverage |
| **Overall M14 Program** | **PARTIAL** (Reproducible Local Completion, **Blind Held-Out Execution BLOCKED**) | Complete reproducible local competitive & paired performance evidence achieved; M15 ready for owner review |

---

## 9. Reproduction Commands & Raw Evidence References

- Reconcile preserved SecureTrail `v1.json` run:
  `node benchmarks/accuracy/evaluate.js benchmarks/accuracy/manifest/v1.json benchmarks/accuracy/reports/securetrail-v1-final2-results.json benchmarks/accuracy/reports/securetrail-v1-reconciled-report.json benchmarks/accuracy/reports/securetrail-v1-reconciled-report.md`
- Run authentic dependency corpus generator (already frozen):
  `node benchmarks/accuracy/corpus/build-authentic-deps.js`
- Run competitor suites (requires pinned binaries under `%USERPROFILE%\.cache\securetrail-m14-tools`):
  `node benchmarks/accuracy/run-competitors.js secrets` / `sast` / `deps`
- Run paired performance trials:
  `node benchmarks/accuracy/run-paired-perf.js`
- Raw evidence files under `benchmarks/accuracy/reports/`:
  - `securetrail-v1-final2-{results,report}.{json,md}` (preserved untouched)
  - `securetrail-v1-reconciled-report.{json,md}`
  - `gitleaks-v1-secrets-{results,report}.{json,md}`
  - `trivy-v1-secrets-{results,report}.{json,md}`
  - `semgrep-v1-sast-{results,report}.{json,md}`
  - `securetrail-authentic-deps-{results,report}.{json,md}`
  - `trivy-authentic-deps-{results,report}.{json,md}`
  - `osv-scanner-authentic-deps-{results,report}.{json,md}`
  - `paired-performance-v1.json`

---

## 10. Independent Consolidation Audit (2026-12-02)

The frozen 200-scenario manifest remains byte-for-byte unchanged (`ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3`). This section adds interpretation and reproducibility findings; it does not adjust labels to fit scanner output.

### Common completed-scenario comparisons

The following counts were recomputed from the preserved raw adapter result files by intersecting scenario IDs whose status was `completed` for every tool in that comparison, then evaluating the exact same subset for each tool. Incomplete and unsupported cases are excluded from accuracy metrics and remain reported in the full results.

| Capability and shared subset | Tool | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Secrets, 59/60 scenarios | SecureTrail 1.2.1 | 13 | 3 | 24 | 21 | 81.3% | 35.1% | 49.1% |
| | Gitleaks 8.30.1 | 7 | 0 | 30 | 23 | 100.0% | 18.9% | 31.8% |
| | Trivy 0.76.2 secret rules | 4 | 0 | 33 | 23 | 100.0% | 10.8% | 19.5% |
| JS/TS SAST, 51/60 scenarios | SecureTrail 1.2.1 | 26 | 2 | 3 | 20 | 92.9% | 89.7% | 91.2% |
| | Semgrep CE 1.187.0 with `njsscan` rules | 6 | 2 | 23 | 20 | 75.0% | 20.7% | 32.4% |
| Authentic dependency fixture, 18/20 scenarios | SecureTrail 1.2.1 (9-record OSV extract) | 9 | 1 | 1 | 8 | 90.0% | 90.0% | 90.0% |
| | Trivy 0.76.2 (`trivy-db:2`) | 9 | 0 | 1 | 8 | 100.0% | 90.0% | 94.7% |
| | OSV-Scanner 2.7.1 (`all.zip`) | 10 | 0 | 0 | 8 | 100.0% | 100.0% | 100.0% |

These are narrow results for the listed rules, snapshots and fixtures. They do not establish overall superiority. Semgrep is represented only by the OSI-licensed `njsscan` rules, not the broader Semgrep Registry or proprietary rules/engine. Gitleaks and Trivy secret engines have different provider patterns, entropy gates and stopword filters. The primary corpus uses visibly synthetic, often repetitive or zero-padded tokens; some values do not satisfy competitors' entropy/realism gates and many do not represent issued credentials. This makes the secret corpus useful for format-rule regression but unsuitable as a sole measure of live-credential detection. Keep labels frozen and add a separately versioned format-realistic synthetic calibration set before broader secret-detection claims.

### Scope of 84 out-of-scope findings

The 84 findings are correctly excluded from scenario-category TP/FP totals, but the earlier statement that all are “legitimate secondary rule hits” is too categorical. Seventeen `DEP-006` items are remediation/upgrade advice, not additional vulnerability detections. Six `DEP-009` items accompany incomplete pnpm analysis and are uncertainty signals. Nineteen `ENV-001` and twenty-six `ENV-006` items are environment hygiene/policy observations whose project-level relevance cannot be inferred from one-file fixtures. Fourteen `ENV-020` items are likely fixture-isolation artifacts because variables are intentionally not consumed in the tiny scenario source. Two cross-triggered environment rules may be redundant on the same contract drift. Preserve these counts, but do not call all 84 confirmed true positives or all 84 false positives.

### Provenance and offline behavior recheck

- The official npm `securetrail@1.2.1` tarball integrity was checked during the RF comparison. Gitleaks 8.30.1 and Trivy 0.76.2 Windows archives match their official `checksums.txt`; OSV-Scanner 2.7.1 matches its official `SHA256SUMS`. Their executable versions and executable hashes were also rechecked.
- The Semgrep 1.187.0 Windows wheel SHA-256 `fc28bd9430e042299aab11315839732fca10786acae34b9f2c9cc6ad3b0dda0a` matches the PyPI release checksum; its PyPI license expression is `LGPL-2.1-or-later`. The local Semgrep `--version` probe currently fails with `CertOpenSystemStore returned NULL`, so its stored raw run is present but the adapter cannot reproduce/verify the invocation in this recovery environment. Treat its scores as historical raw evidence pending a successful offline repro.
- The local `njsscan` archive hash and exact source commit were checked, and its included license is LGPL-3.0. Gitleaks/Trivy archive hashes and OSV executable hash have official checksum-file matches. The OSV `all.zip` and Trivy database files match their locally recorded SHA-256 values; no independently signed digest for those downloaded database objects was preserved, so these are pinned local hashes, not verified publisher signatures.
- Adapters use local rule/database paths, fixed `execFile` arguments without a shell, offline/skip-update flags and disabled Semgrep metrics. The harness does not provide OS-level egress blocking. The recorded commands do not upload fixture contents, but a strict no-network guarantee requires an externally isolated runner.
- Tool versions and the visible manifest hashes are recorded. The report retains original per-tool raw results. These artifacts do not contain process transcripts from an independent verifier, so raw results plus local checksum evidence are not equivalent to a signed, third-party attestation.

### Performance comparability limits

The paired timing harness is Windows PowerShell-specific. It samples the launched process, not a process tree. Semgrep's `semgrep-core` child CPU is excluded from Windows `TotalProcessorTime`; its separate core time and memory counters are not comparable to the other tools' process counters. The Semgrep RSS number uses the larger of wrapper and core-reported values, not their aggregate. The “startup” cases are one-file scans and include real analysis. Three trials use one cold and two warm executions, with the median combining them. Dependency timing uses SecureTrail's nine-record subset against Trivy's roughly 1.87 GB DB and OSV's roughly 275 MB archives. These numbers are useful as recorded environment measurements, not equivalent-workload or universal performance guarantees.

### Overall gate correction

Competitive artifacts and a local comparator implementation exist, but Semgrep's execution is not currently reproducible, the secret corpus needs separate high-entropy realistic calibration, advisory snapshot sizes/provenance differ, and the blind labels are visible in the same repository. The M13.7 15% relative runtime/RSS target remains FAILED; its scoped synthetic absolute-budget exception remains unchanged. M14 is **PARTIAL** until an independent blind evaluation process and the stated reproducibility corrections are reviewed. Nothing in this report authorizes M15 or a release.

### Supplement v1.1 calibration and final interpretation

The separately versioned `secrets-format-supplement-v1.1.json` contains 16 cases with corrected expected locations, eight positives and eight negative controls. Manifest SHA-256: `ab7210a139a663a3d7f27a9cd35bce52157416abdb6eb6a580515008f94aacac`. Results are preserved in the `*-secrets-format-supplement-v1.1-report.json` artifacts:

| Tool | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SecureTrail 1.2.1 | 7 | 4 | 1 | 5 | 63.6% | 87.5% | 73.7% | 37.5% |
| Gitleaks 8.30.1 | 7 | 2 | 1 | 7 | 77.8% | 87.5% | 82.4% | 12.5% |
| Trivy 0.76.2 | 4 | 2 | 4 | 7 | 66.7% | 50.0% | 57.1% | 12.5% |

This visible synthetic calibration set is small, intentionally format-focused and not a prevalence sample. It highlights public-identifier and context false positives as well as format misses; it does not support broad comparative claims. The v1.0 supplement had incorrect expected line offsets and is superseded; preserve its files for audit but do not cite its scores.

The previously stated 84 out-of-scope items are not uniformly legitimate additional detections: 17 `DEP-006` entries are remediation advice, six `DEP-009` entries accompany incomplete pnpm analysis, 19 `ENV-001` and 26 `ENV-006` are context-dependent hygiene observations, 14 `ENV-020` are likely fixture isolation artifacts, and two environment rules cross-trigger. The original count and raw output remain preserved, but these are excluded from category scoring and cannot all be called true positives or false positives.

See [M14 Final Review](M14-FINAL-REVIEW.md) for the consolidated external feedback, source provenance, reproducibility caveats and independent blind protocol. Overall M14 remains **PARTIAL**; blind evaluation is **BLOCKED**.
