# Prioritized detection-gap backlog

This backlog synthesizes SecureTrail v1.2.1 results on the frozen 200-scenario synthetic corpus (`ca46988f...`), the 20-scenario authentic-OSV dependency corpus (`e2a14f3e...`), and paired competitor runs (Gitleaks 8.30.1, Semgrep CE 1.187.0 + `njsscan` LGPL-3.0, Trivy 0.76.2, OSV-Scanner 2.7.1).

## M15 — Secrets and dependency inventory

1. **Improve static secret recall and synthetic/multiline/doc placeholder precision**
   - On the 59 supported secret scenarios in `v1.json`, SecureTrail achieved 13 TP, 3 FP, 24 FN, 21 TN (Precision 81.3%, Recall 35.1%, F1 49.1%).
   - Missing classes include provider prefixes (`ghp_`, `glpat-`, `sk-proj-`, `sk-ant-api03-`, `sk_live_`, `xoxb-`, `SG.`, `AKIA...`), Slack webhooks, Bearer/JWT inline & template literals, multiline env values, YAML/Dockerfile/dotenv deployment secrets, and static literal concatenation.
   - False positives occurred on documentation examples (`sec-example-domain-uri` and 2x `sec-multiline-doc-placeholder`), whereas Gitleaks 8.30.1 and Trivy 0.76.2 had 0 FP across all 23 negative controls (albeit with lower recall on zero-padded synthetic suffixes).
   - Add scoped allowlists, commit-range / staged-file modes, and fingerprint baselines while keeping validation offline by default.

2. **Repair lockfile coverage (`pnpm-lock.yaml`), transitive deduplication, workspace lockfile attribution, and PyPI normalization**
   - On `v1.json`, SecureTrail had 16 TP, 1 FP, 3 FN, 11 TN across 30 completed dependency scenarios (Precision 94.1%, Recall 84.2%, F1 88.9%, Coverage 78.9%), plus 1 TP (`dep-pypi-advisory-partial-response`) and 1 FP (`dep-npm-unresolved-range`) in incomplete runs. Six `pnpm` scenarios were incomplete (`SCANNER_COVERAGE_INCOMPLETE`), and 3 completed misses occurred (`dep-npm-missing-lockfile`, `dep-npm-malformed-lockfile`, `dep-pypi-vuln-normalized-name`).
   - On the 20 authentic-OSV scenarios (`authentic-deps-v1.json`), SecureTrail achieved 9 TP, 1 FP, 1 FN, 8 TN (Precision 90.0%, Recall 90.0%, F1 90.0%, Coverage 90.0%) versus OSV-Scanner 2.7.1 at 11 TP, 0 FP, 0 FN, 9 TN (100% F1, 100% coverage) and Trivy 0.76.2 at 9 TP, 0 FP, 2 FN, 9 TN (100% precision, 81.8% recall).
   - Concrete M17 fixes needed: full `pnpm-lock.yaml` v6/v9 parsing (which OSV-Scanner handled cleanly), deduplicating identical transitive package+advisory emissions (`dep-npm-vuln-transitive` and `auth-npm-minimist-transitive` each produced 1 TP + 1 duplicate FP), consistent workspace `package-lock.json` resolution (`auth-npm-json5-workspace` missed), and PEP 503 PyPI name normalization (`Fixture_Romeo`).

## M16 — JavaScript and TypeScript analysis

1. **Address missed flows and reduce over-broad SSRF/redirect false positives**
   - On the 55 supported SAST scenarios in `v1.json`, SecureTrail achieved 26 TP, 2 FP, 3 FN, 20 TN on completed runs (Precision 92.9%, Recall 89.7%, F1 91.2%, Coverage 92.7%), plus 1 TP (`sast-path-traversal-svelte-server-route`) and 1 FP (`sast-server-side-request-forgery-astro-frontmatter-url`) inside incomplete runs.
   - Completed misses: `sast-command-injection-spawn-shell-true`, `sast-unsafe-redirect-window-location`, `sast-unsafe-redirect-redirect-function-parameter`.
   - Completed false positives: `sast-server-side-request-forgery-fixed-origin-path` (fixed origin + `encodeURIComponent`) and `sast-unsafe-redirect-allowlisted-redirect` (allowlist check via `allowedOrigins.has`).

2. **Expand embedded script completeness (JSX/React, Vue, Svelte, Astro) and consider prototype pollution rules**
   - Four embedded/JSX SAST cases were incomplete (`SAST_PARSE_ERROR` on React `dangerouslySetInnerHTML`; `SAST_TEMPLATE_NOT_ANALYZED` on Vue, Svelte, Astro).
   - Five prototype-pollution scenarios remain `unsupported` across both SecureTrail and `njsscan`.

## M18 — Environment contracts

1. **Improve framework exposure (`ENV-007`..`ENV-011`) and configuration rule recall (`ENV-004`, `ENV-017`..`ENV-025`)**
   - On the 39 supported environment scenarios in `v1.json`, SecureTrail achieved 11 TP, 2 FP, 16 FN, 12 TN (Precision 84.6%, Recall 40.7%, F1 55.0%, Coverage 100.0%).
   - Key missed rules: framework-prefixed sensitive env vars (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`), `ENV-004` hardcoded env password, `ENV-017` (`AUTH_REQUIRED=false`), `ENV-018` (`ADMIN_ALLOWED_IPS=*`), `ENV-019`/`ENV-020`/`ENV-022` contract drift, `ENV-024` workspace production override, and `ENV-025` client component reading server env var.
   - False positives / line mismatches: `env-duplicate-env-declarations` attributed to line 1 instead of conflicting line 2; `env-weak-cookie-default` emitted two `ENV-016` findings instead of consolidating or scoping per line.
   - Review whether collateral `ENV-001` / `ENV-006` / `ENV-020` emissions (61 out-of-scope findings on `.env` fixtures) should be configurable or grouped in strict summaries.

## Validation order

1. Reproduce the exact labelled fixture failure with a standalone regression test.
2. Add both positive and negative controls for the underlying detector change.
3. Keep `manifest/v1.json` and `authentic-deps-v1.json` ground-truth labels untouched unless independently reviewed; record new SHA-256 locks if any manifest ever changes.
4. Re-run targeted tests, full Jest coverage, TypeScript checks, build, self-scan SARIF validation, and paired performance checks.
