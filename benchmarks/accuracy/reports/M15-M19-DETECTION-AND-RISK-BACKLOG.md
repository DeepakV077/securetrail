# M15–M19 Evidence-Driven Backlog

This backlog combines the frozen synthetic benchmark gaps with the synthetic external-feedback reproductions. Scores are relative review priorities, not measured probabilities: impact, reproducibility, trust, false-negative risk, and complexity are each rated 1 (low) to 5 (high). High complexity is a cost. No item is authorized for implementation by this report.

| Rank | Milestone / work item | Evidence and expected outcome | Impact | Repro | Trust | FN risk | Complexity |
|---:|---|---|---:|---:|---:|---:|---:|
| 1 | M15: provider-aware credential validation and recall | Primary corpus and v1.1 calibration show misses for PAT/database formats and provider-specific authenticity gaps. Improve recall without turning public IDs into secrets. | 5 | 4 | 5 | 5 | 4 |
| 2 | M17: exact dependency eligibility/completeness | RF2-05: published build reports Python requirements 0/0 complete; current source 1/1 complete. Keep offline advisory absence explicit. | 5 | 5 | 5 | 5 | 2 |
| 3 | M16: client/server source and sink context for SSRF | RF1-12 relative browser fetch did not reproduce as SSRF; classify browser fetch separately from server-side request sinks and preserve server-side detection. | 5 | 4 | 5 | 4 | 4 |
| 4 | M18: environment value-state and file-role semantics | RF1/RF2 report `.env.example` state/classification confusion; CLI JSON cannot prove rendered-value behavior. Establish precise template/runtime states and explicit unknowns. | 4 | 3 | 5 | 3 | 3 |
| 5 | M15: placeholder, comments, test/scratch context | RF1-02, RF1-06/RF2-02 and RF2-03 reproduce env substitution, low-confidence test literals, and critical placeholder URI. Separate syntax from credential evidence; comments and test scope should inform confidence, never suppress blindly. | 4 | 5 | 5 | 3 | 3 |
| 6 | M17: pnpm, aliases and partial advisory responses | Six incomplete pnpm cases had DEP-009 uncertainty signals; improve lock parsing, advisory alias de-duplication and exact partial coverage. | 5 | 4 | 4 | 5 | 4 |
| 7 | M19: intrinsic severity vs contextual risk and remediation | Reviewers report critical placeholder severity and inappropriate rotate/ignore advice. Preserve intrinsic severity, add confidence/context/uncertainty fields, and tie recommendations to verified evidence. | 4 | 3 | 5 | 2 | 4 |
| 8 | M16: supported JS/TS taint and embedded-template coverage | Benchmark includes source/sink, aliasing, sanitizer, cross-function/module, Vue/Svelte/Astro gaps. Add focused supported-language cases without implying Python support. | 5 | 4 | 4 | 5 | 5 |
| 9 | M18: Python environment discovery and Flask config context | RF2-04 shows Python environment reads are not eligible; add inventory only with explicit completeness and scope semantics. Assess inheritance, debug, secret fallback, CSRF and proxy trust as context-specific signals. | 4 | 4 | 4 | 4 | 4 |
| 10 | M17: dependency path exposure | Track direct/transitive and production/development paths and monorepo scope before contextual risk ranking. Existing synthetic database sizes are not equivalent. | 4 | 3 | 4 | 3 | 4 |
| 11 | M16 or separate roadmap extension: dedicated Python SAST | RF2-06..14 are unsupported, not misses within current JS/TS claims. Treat Python parsing/taint, Flask redirects, Jinja/HTML JS, debug, CSV/XLSX and document generation as a separately scoped product-support decision. | 5 | 5 | 5 | 5 | 5 |
| 12 | M14 evidence maintenance: realistic calibration and independent blind corpus | Keep primary labels immutable; improve credential realism, complete Semgrep reproduction, comparable signed advisory snapshots and independent blind labels. | 4 | 5 | 5 | 4 | 3 |

## Milestone acceptance notes

- **M15 — Secret intelligence:** improve provider-specific recall, credential authenticity checks, encoded-secret semantics and confidence. Reduce placeholder/test noise using context and calibrated evidence, not blanket path suppression. Preserve test and example files as scan inputs.
- **M16 — SAST intelligence:** model runtime boundaries and SSRF sources accurately; improve taint and embedded HTML/Jinja script analysis only after explicit support decisions. Report unsupported languages and partial parser results.
- **M17 — Dependency intelligence:** fix pnpm completeness; add Python/Go inventory with honest support states; normalize aliases; retain graph/path context and production-vs-development exposure; treat unavailable advisory feeds as incomplete.
- **M18 — Environment intelligence:** distinguish absent, empty, nonempty, example-only, runtime and unresolved computed values. Add Python env access as inventory only after supported file accounting. Model Flask configuration scopes only if Python support is approved.
- **M19 — Risk intelligence:** keep intrinsic severity separate from contextual risk, attach confidence and explicit uncertainty, incorporate coverage into posture, and make remediations evidence-specific. Do not advise rotation for synthetic or placeholder values without proof of exposure.

### Independent priority scoring rule

Security impact, false-negative risk and user trust should drive ordering; reproducibility governs confidence in an item; complexity informs sequencing but must not silently demote critical coverage defects. Re-score with real sanitized reports and independently labelled cases before implementation planning. Python SAST remains a roadmap extension decision, not an implicit expansion of current support.
