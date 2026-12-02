# M14 Final Review — 2026-12-02

## Verdict

**M14: PARTIAL.** The local framework, frozen synthetic corpus, local competitor artifacts, feedback reproductions, and reports are available. The blind evaluation gate remains **BLOCKED** because the labels and scenarios are visible to the implementation agent. Exact reviewer-specific claims also remain evidence-limited because neither sanitized source repositories nor finding reports were supplied. Semgrep execution did not reproduce in this recovery environment. This report does not authorize M15.

## Competitive evidence validity

The primary manifest remains frozen at SHA-256 `ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3` (200 labelled scenarios). Its development/held-out split is visible and is regression evidence, not blind evaluation. Common-completed subsets were recomputed from preserved raw results in [the competitive report](M14-COMPETITIVE-BENCHMARK-REPORT.md): secrets 59/60, JS/TS SAST 51/60, and authentic dependencies 18/20. These subsets make execution completeness symmetric, but do not make capabilities or databases identical.

The secret strings in the primary corpus are synthetic, frequently repetitive or padded, and some fail competitor entropy, stopword, or provider-authenticity filters. They are useful for rule-format regression, not a sole proxy for issued credentials. A separate visible 16-case high-entropy calibration supplement v1.1 has manifest SHA-256 `ab7210a139a663a3d7f27a9cd35bce52157416abdb6eb6a580515008f94aacac`. Results: SecureTrail 7 TP/4 FP/1 FN/5 TN; Gitleaks 7/2/1/7; Trivy 4/2/4/7. This small corpus exposes false-positive and recall tradeoffs; it is not a production prevalence estimate. Supplement v1.0 had incorrect expected line offsets and is preserved only as superseded evidence; do not cite its scores.

Semgrep CE was exercised only with the 100-rule `njsscan` set, not the full Semgrep registry or proprietary offerings. Its pinned wheel and rules have recorded hashes/licenses, but its current `--version` probe fails with `CertOpenSystemStore returned NULL`; preserve its stored raw scores as historical evidence pending reproducible execution. Trivy and OSV use much larger advisory datasets than SecureTrail's nine-record extract. Locally calculated database hashes pin the bytes but do not provide signed publisher attestations. The paired harness is Windows-specific and samples root processes rather than complete process trees; Semgrep child CPU is omitted and child RSS is not aggregated. “Startup” includes one-file analysis, and medians mix one cold and two warm trials. Treat performance as exploratory.

The 84 out-of-scope observations are not 84 verified additional detections: 17 are remediation suggestions, 6 coincide with incomplete pnpm scans, 19/26 are environment policy observations, 14 likely reflect intentionally isolated fixtures, and 2 are cross-triggered environment rules. They remain excluded from scenario accuracy totals; do not label the whole set true positives or false positives. No overall superiority claim is supported.

## Reproducibility and provenance

Published `securetrail@1.2.1` tarball SHA-512 matched npm registry `dist.integrity` (`sha512-4gVPy8KUUH+SzopLMsSlt75A6uHhjvQoGV+ZPexuowkHHpaGf6aSa9fyJk1ppLRdFueJULyfwcYKPtlvoQVUCw==`). The development checkout also reports version 1.2.1, but its `dist` is not byte-identical to published `dist` (220 vs 484 files, 51 common-path differences, 264 development-only files); results are labelled separately. Gitleaks 8.30.1, Trivy 0.76.2 and OSV-Scanner 2.7.1 match official release checksum files. Semgrep 1.187.0 wheel hash matches PyPI; `njsscan` source commit and LGPL-3.0 license are recorded. OSV and Trivy database object hashes are local pins without preserved signed digest provenance. Adapters use fixed arguments, local data/rules, offline flags and `execFile` without a shell, but there is no OS-level egress sandbox. No fixture upload is part of the invocation; absolute no-network claims require an externally isolated runner. Tool pins and artifact hashes are under `benchmarks/accuracy/adapters/` and `reports/`.

## External feedback validation

The separately versioned 28-record synthetic corpus is `benchmarks/feedback/fixtures-v1.js`; sanitized evidence is `benchmarks/feedback/results/regression-v1-final3.json`. The harness reads fixture files only; it never executes or imports target application code. It captures normalized identity/location/severity/confidence, coverage, diagnostic codes, controls, and a remediation digest, without raw source or finding prose. It uses offline scanner arguments. The latest run used the published tarball whose integrity is above and the current development CLI. The exact command and setup are in `benchmarks/feedback/README.md`.

Synthetic analogue dispositions: RF1-02 `SEC-SECRET-018` for TOML `env(NAME)` is still reproducible; RF1-06/RF2-02 test/scratch passwords emit low-confidence, low-severity `SEC-SECRET-017`; RF1-09 emits `ENV-022` for a public variable despite localhost default; RF2-03's placeholder database URI emits critical `SEC-SECRET-013`; RF1-03/RF1-04 do not produce the alleged secret finding; RF1-12 relative browser fetch produces no SAST SSRF finding. RF2-04 Python environment access is unsupported/unseen (0 eligible files). RF2-05 is a synthetic confirmed development-source improvement: published dependency scan reports 0 eligible/0 analyzed but complete, while current source reports 1/1 complete; its `VULN_LOOKUP_OFFLINE` diagnostic correctly means no advisory conclusion. RF2-06 through RF2-14 are unsupported Python SAST capabilities, with the SAST scanner reporting incomplete unsupported inputs. The published and development CLI report outputs are not evidence that a UI displayed values incorrectly; secret redaction prevents validating display behavior from these reports. Review-specific severity, recommendations, framework context and root causes require the original sanitized observations. The 28 row-level statuses and reproduction metadata are in the result artifact; status applies only to each synthetic analogue.

## Blind independent evaluation protocol

1. An independent reviewer authors fixtures and labels, with positive, negative, unsupported and incomplete cases, in a separate access-controlled location. The implementation agent cannot read labels or fixtures before scoring.
2. Freeze the corpus, manifest digest, scanner package/build digest, config, supported-capability matrix, tool versions, environment, and exact command before execution. A custodian records hashes and retains labels.
3. A clean isolated runner receives fixtures and frozen binaries/config only; it has no network access unless a specific capability test requires an explicitly recorded service. It emits sanitized normalized findings and process/coverage outcomes, not labels or source.
4. The independent evaluator joins output to labels one-to-one by scenario, category, normalized identity, path and location/advisory identity. It records unsupported, incomplete, timeout, failure, FP/FN and valid TN separately.
5. Publish hashes and aggregate results first. Reveal labels after the run is sealed. Any correction requires an independent written rationale, new corpus version and rerun; never tune against hidden labels before scoring.

Visible held-out cases in the current repository do not satisfy this protocol.

## Verification and changes

At recovery start, HEAD was `53fa2585abf217af09d692d61ef486330106b2f6`; package version was 1.2.1; no staged changes and no production source changes were present. The feedback harness was rerun and produced `regression-v1-final3.json` (28 records). Final test/coverage/self-scan/package results are recorded in `IMPLEMENTATION_STATUS.md` after this report's verification pass. The original M13.7 relative runtime/RSS gate remains failed; its narrow synthetic absolute-budget owner exception is unchanged.

## Commit proposal (not executed)

1. `chore(deps): update cross-spawn security resolution` — only `package-lock.json` (development dependency resolution; package manifest and version unchanged).
2. `test(benchmark): add M14 corpus evaluator and adapters` — `benchmarks/accuracy/` evaluator, manifests, adapters and focused tests.
3. `test(benchmark): add competitive evidence and calibration supplement` — raw reports, supplement, hashes/locks and competitive synthesis. Keep primary frozen labels separate.
4. `test(feedback): add sanitized external regression corpus` — feedback fixtures, runner, final3 result, instructions and test.
5. `docs: consolidate M14 evidence and M15-M19 backlog` — final review, backlog, accuracy README, roadmap and implementation ledger.

No files were staged or committed. M14 remains at owner review; no M15 work began.
