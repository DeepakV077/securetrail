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
| M14 | M13.7.2 acceptance and explicit program start | Queued; do not start as part of Phase A closeout. At least 200 meaningful labelled cases across four scanners. Pinned equivalent local comparisons with Gitleaks, Semgrep CE, Trivy and OSV-Scanner. Publish methodology and aggregates for accuracy, coverage, time and memory. |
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
