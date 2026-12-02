# Accuracy benchmark: SecureTrail

Corpus version: 1.0.0. Tool version: 1.2.1. Rule set: sha256:b6af10a5e75c682ddbe1313e7738a3882a5da0bbb2c05316e9f1494187abde67.
Manifest SHA-256: e2a14f3e1cb21ecad8a72b753ea53b6052bb407d36f2489e5e56debafb3f0c64.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js deps`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dependencies | 9 | 1 | 1 | 8 | 90.0% | 90.0% | 90.0% | 90.0% | 90.0% |

Scenario totals: 20 total (18 completed = 10 positive [10 expected findings] + 8 negative [8 TN + 0 FP scenarios]; 2 incomplete; 0 failed; 0 unavailable; 0 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 11.

## Incomplete, failed, unsupported, and unavailable scenarios

- auth-pnpm-semver-clean: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE
- auth-pnpm-semver-vuln: supported/incomplete — SCANNER_COVERAGE_INCOMPLETE

## False-positive and false-negative identities

- auth-npm-json5-workspace false negatives: `["auth-npm-json5-workspace","dependencies","known-vulnerability","package-lock.json",1,null,["cve-2022-46175","ghsa-9c47-m6qq-7p4h"]]`
- auth-npm-minimist-transitive false positives: `["auth-npm-minimist-transitive","dependencies","known-vulnerability","package-lock.json",1,null,["cve-2021-44906","ghsa-xvch-5gv4-984h"]]`
