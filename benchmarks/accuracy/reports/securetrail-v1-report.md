# Accuracy benchmark: SecureTrail

Corpus version: 1.0.0. Tool version: 1.2.1.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dependencies | 17 | 1 | 3 | 11 | 94.4% | 85.0% | 89.5% | 81.6% | 81.6% |
| environment | 11 | 2 | 16 | 12 | 84.6% | 40.7% | 55.0% | 100.0% | 100.0% |
| sast | 27 | 3 | 3 | 20 | 90.0% | 90.0% | 90.0% | 92.7% | 92.7% |
| secrets | 13 | 3 | 24 | 21 | 81.3% | 35.1% | 49.1% | 100.0% | 100.0% |

Out-of-scope findings excluded from capability-specific accuracy counts: 84.

## Incomplete, failed, unsupported, and unavailable scenarios

- dep-go-local-replace-unsupported: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- dep-npm-unresolved-range: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-patched-v6: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-patched-v9: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-vuln-direct: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-vuln-optional: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-vuln-peer: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-pnpm-vuln-v9: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- dep-python-vcs-unsupported: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- env-dynamic-env-unresolved: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-cross-site-scripting-react-dangerous-html: supported/incomplete — SAST_PARSE_ERROR
- sast-cross-site-scripting-vue-script-template: supported/incomplete — SAST_TEMPLATE_NOT_ANALYZED
- sast-path-traversal-svelte-server-route: supported/incomplete — SAST_TEMPLATE_NOT_ANALYZED
- sast-prototype-pollution-assign-proto-key: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-explicit-key-rejection: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-nested-merge: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-null-prototype-dictionary: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-object-assign-json: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-server-side-request-forgery-astro-frontmatter-url: supported/incomplete — SAST_TEMPLATE_NOT_ANALYZED
- sec-runtime-fragment-construction: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
