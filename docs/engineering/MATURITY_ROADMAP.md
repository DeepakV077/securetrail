# SecureTrail maturity roadmap

The program advances when required evidence for a milestone passes. Complete the local M13.4 and M13.5 gates before starting independent M13.6 work. Hosted CI remains a separate acceptance gate and requires owner-approved Git operations. The [implementation ledger](IMPLEMENTATION_STATUS.md) records verification and unresolved risks.

| Milestone | Dependencies | Scope and acceptance gate |
| --- | --- | --- |
| M13.3 | M13.2 | Six existing detection improvements verified. One-to-one labelled matching, exact FP/FN regression, stable ordering and fingerprints. |
| M13.4 | M13.3 for milestone closure | Every repository-controlled read audited. Containment, junctions, size, encoding, malformed/deep data, mutation and legacy paths covered by tests. Explicit external config has a distinct trust policy. |
| M13.5 | M13.4 for milestone closure | Safe report writes and overwrite contract. Required scanners, root advisory coverage, JSON/SARIF validation and Action exit outcomes tested. |
| M13.6 | M13.5 | Exact aggregate sets and per-scanner file outcomes, additive reporting, and explicit embedded analysis failures. |
| M13.7 | M13.6 | Compare with M13.2 at 100, 1,000, 5,000 and, where practical, 10,000 files. Record runtime, CPU, RSS, heap, event-loop delay, cancellation and equivalent coverage by concurrency. Keep median runtime and RSS regression within 15% at 1,000 files or document the tradeoff. |
| M13.7.1 | M13.7 | Profile the optimized Windows candidate, remove redundant work at equivalent security and coverage, and recheck the 15% runtime and peak RSS targets with fresh paired trials. Record any remaining performance gap and its tradeoffs. |
| M13.7.2 | M13.7.1 | Instrument read and parse lifetimes, verify bounded shared acquisition and mutation behavior, and rerun the original 15% paired benchmark gate. Keep that target recorded as unmet; the owner approved a scoped exception for the recorded synthetic absolute budgets only. Hosted CI is pending. |
| M14.1 | M13.7.2 acceptance and explicit program start | Implement independent versioned manifests, adapter contract, one-to-one evaluator, execution states, deterministic reports, and schema/identity regression tests. |
| M14.2 | M14.1 | Author and review at least 200 distinct ground-truth scenarios at 60 secrets, 60 SAST, 40 dependency, 40 environment; pin advisory snapshots; keep development and held-out splits distinct; no expected result may be inferred from SecureTrail output. |
| M14.3 | M14.1–M14.2 | Optional local-only adapters for SecureTrail, Gitleaks, Semgrep CE, Trivy, and OSV-Scanner. Pin exact tool/rule/database versions. Do not download binaries or send source to external services without owner approval. |
| M14.4 | M14.1–M14.3 | One-to-one normalized scenario/category/path/location/advisory matching; TP/FP/FN/TN and precision/recall/F1/rates; explicit zero denominators, incomplete runs, and unsupported capabilities. |
| M14.5 | M14.3–M14.4 | Paired sequential repeated performance runs at equivalent coverage; separate cold/warm, runtime/CPU/memory and cancellation; preserve M13.7 failed relative target and scoped exception. |
| M14.6 | M14.4–M14.5 | Deterministic JSON/Markdown reports with hashes, raw samples, category/capability results, error examples, reproduction steps, limitations, and prioritized M15–M18 backlog. |
| M14.7 | M14.2–M14.6 | Freeze/version hold-out labels, require reviewed ground-truth changes, prevent fixture-marker rules, and document visibility limits. M14 passes when results are reproducible and fairly scoped, not when SecureTrail wins. |
| M15 | M14 | Refine provider, generic, entropy and encoded detection. Add scoped allowlists, commit ranges, staged/changed files, stdin and fingerprint baselines. Keep credential validation offline by default. |
| M16 | M14 | Improve JS/TS dataflow, framework rules, evidence, confidence and declarative rules. Establish per-class positive and negative tests and document limits. |
| M17 | M14 | Verify workspace graphs, ecosystem version and advisory semantics, licenses, integrity, freshness and offline limits. Evaluate CycloneDX and SPDX without claiming runtime reachability. |
| M18 | M14 | Verify framework-aware environment contracts, variable correctness, deployment precedence and uncertainty with labelled fixtures. |
| M19 | M15–M18 | Explainable risk scoring, traceable correlations and trends. Preserve critical findings and coverage uncertainty. Label inferred chains. |
| M20 | M19 | Deterministic policies for coverage, findings, new changes and scoped expiring suppressions. Verify trusted policy precedence and exit contracts. |
| M21 | M20 | Verify CLI, packaging, Windows, cancellation, output and remediation workflows. Preserve defaults and existing entry points. |
| M22 | M20–M21 | Verify GitHub Actions, GitLab, generic CI, pre-commit and SARIF workflows with reproducible configuration and least privilege. |
| M23 | M21–M22 | Stabilize extension interfaces and evaluate adapters, rule packs, VS Code and MCP under explicit trust. Core scans remain self-contained. |
| M24 | M23 | Threat-model review and isolated adversarial fixtures covering filesystem, parsing, network, resource, process, output, secrets and policy boundaries. Record residual risks. |
| M25 | M24 | Verify supported platforms, CLI/report/package contracts, build and artifact integrity. Prepare disclosure, contribution, support, architecture, threat model, benchmark and release documentation. Release requires owner approval. |

Engineering references for matched capabilities and workflows are [Trivy](https://github.com/aquasecurity/trivy), [Semgrep CE](https://github.com/semgrep/semgrep), [Gitleaks](https://github.com/gitleaks/gitleaks), and [OSV-Scanner](https://github.com/google/osv-scanner). Pin versions and document scope before making quantitative comparisons.

### M14 checkpoint — 2026-12-02

M14 competitive completion is finished with reconciled Stage A ground truth (`ca46988f...`), authentic offline OSV/Trivy advisory snapshots (`authentic-osv-v1.json`, `trivy-db:2`, OSV `all.zip`), verified pinned competitor executions (Gitleaks 8.30.1, Semgrep CE 1.187.0 + `njsscan` LGPL-3.0, Trivy 0.76.2, OSV-Scanner 2.7.1), capability-scoped evaluations, and sequential paired performance baselines (`paired-performance-v1.json`). Stage A fixed incomplete-run TP/FP asymmetry and advisory alias overlap matching in `evaluator/index.js`, reconciling the 200 scenarios to 66 TP, 8 FP, 46 FN, 64 TN on completed runs plus 2 TP / 2 FP partial findings in 12 incomplete runs, 9 unsupported scenarios, and 84 classified out-of-scope collateral findings. Because no external private repository exists in this session, genuine **Blind Held-Out Execution remains BLOCKED**, leaving M14 overall **PARTIAL** (all reproducible local Stages A, C, D, E, F **PASS**; Stage B **PARTIAL**). M15 remains queued pending owner review of `benchmarks/accuracy/reports/M14-COMPETITIVE-BENCHMARK-REPORT.md`.

### M14 final consolidation — 2026-12-02

The consolidated [final review](../../benchmarks/accuracy/reports/M14-FINAL-REVIEW.md) and [M15–M19 backlog](../../benchmarks/accuracy/reports/M15-M19-DETECTION-AND-RISK-BACKLOG.md) reconcile competitor limitations, v1.1 calibration scores, external feedback synthetic analogues, provenance and the independent blind protocol. `benchmarks/feedback/results/regression-v1-final3.json` records 28 sanitized published-vs-development feedback cases; RF2-05 Python dependency eligibility differs (published 0/0, development 1/1), while Python SAST/environment remain unsupported/uncovered. M14 remains **PARTIAL**, blind evaluation **BLOCKED**. No production scanner behavior changed and M15 is not started. The original M13.7 relative target remains failed; only the scoped synthetic exception is owner-approved.
