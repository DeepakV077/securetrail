# Accuracy benchmark architecture

This harness is development-only and independent of the SecureTrail scanner implementation. The evaluator consumes a versioned ground-truth manifest and adapter-normalized scenario results. It performs one-to-one matching on scenario identity, scanner category, normalized vulnerability category, relative file, line, optional column, and sorted advisory identities. It never infers expected results from scanner output.

## Data flow

```text
versioned manifest -> schema + semantic validation -> isolated scenario fixture
                                                  -> scanner adapter -> normalized results
normalized results + labels -> one-to-one evaluator -> deterministic JSON + Markdown
```

Each adapter must report its exact tool and rule-set versions, capabilities, configuration, execution status per scenario, and normalized findings. `incomplete`, `failed`, and `unsupported` are distinct statuses. Incomplete runs do not create false negatives for findings the tool may not have reached. Unsupported capability is visible and excluded from accuracy denominators. Negative scenarios have an explicit ground-truth reason; true negatives and false-positive rate use only completed, labelled-negative scenarios.

Reports intentionally omit fixture source. Benchmark fixtures use synthetic credentials and inert source text. Adapters must run locally, use fixed arguments without a shell, and must not upload fixture content. Dependency scoring uses a pinned advisory snapshot; live provider checks belong in separate integration runs.

The `development` and `held-out` splits are explicit. Development examples may guide engineering; held-out labels must be frozen before final scoring and may only be changed through a reviewed ground-truth correction. No benchmark tooling or corpus is listed in the npm package allowlist.

Exact optional tool release pins are recorded in `adapters/tool-pins.json`. The harness does not download binaries or advisory databases. The SecureTrail adapter can run locally against either the synthetic fixture snapshot or the separately versioned authentic-OSV-derived dependency snapshot. Local competitor outputs and paired runs are preserved under `reports/` and consolidated in `M14-COMPETITIVE-BENCHMARK-REPORT.md`. These outputs are capability-scoped, not a ranking. In this recovery, Gitleaks, Trivy and OSV-Scanner versions/checksums were rechecked; the Semgrep CE version probe failed because the Windows certificate store could not be opened, so its stored run cannot currently be reproduced. The rules are local, metrics are disabled and adapters pass offline flags; the harness has no OS-level network sandbox. Advisory-database sizes differ substantially between SecureTrail's nine-record snapshot and Trivy/OSV's full offline databases, which limits dependency runtime and coverage comparisons.

## Evaluator contract

Manifest schema: `schema/manifest-v1.schema.json`. The evaluator is exposed for tests from `evaluator/index.js`; the command line validates manifest and result structure before producing reports:

```text
node benchmarks/accuracy/evaluate.js <manifest.json> <adapter-results.json> [report.json] [report.md]
```

After `npm run build`, the local SecureTrail adapter can produce normalized results without network access:

```text
node benchmarks/accuracy/run-securetrail.js benchmarks/accuracy/reports/securetrail-v1-final2-results.json
node benchmarks/accuracy/evaluate.js benchmarks/accuracy/manifest/v1.json benchmarks/accuracy/reports/securetrail-v1-final2-results.json benchmarks/accuracy/reports/securetrail-v1-final2-report.json benchmarks/accuracy/reports/securetrail-v1-final2-report.md
```

The latest raw SecureTrail report is `reports/securetrail-v1-final2-report.json` and `.md`, generated from manifest SHA-256 `ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3`. The earlier `securetrail-v1-report*` and `securetrail-v1-final-report*` artifacts predate the final workspace and partial-advisory scenario corrections and are superseded. Reconciled scoring is in `reports/securetrail-v1-reconciled-report.*`; the competitive synthesis is in `reports/M14-COMPETITIVE-BENCHMARK-REPORT.md`. Reports describe Windows/Node runs. The development/held-out split is visible, not blind; it must not be treated as independent held-out evaluation.

The consolidated final decision and independent review protocol are in `reports/M14-FINAL-REVIEW.md`; the ranked follow-up is `reports/M15-M19-DETECTION-AND-RISK-BACKLOG.md`. External user-feedback synthetic reproductions are separate from the frozen accuracy corpus under `../feedback/`. Current local M14 verdict is PARTIAL; blind scoring is BLOCKED.

Output paths must not already exist. The JSON report contains a SHA-256 of the exact manifest bytes, tool metadata, aggregate and per-category metrics, and per-scenario errors. Result and scenario ordering is deterministic; execution timestamps are omitted.

External scanner adapters are optional. The framework does not download or install scanner binaries. A missing or version-mismatched executable is reported as unavailable rather than silently omitted from a comparison.
