# Accuracy benchmark: OSV-Scanner

Corpus version: 1.0.0. Tool version: 2.7.1. Rule set: osv-all-zip@2026-12-02.
Manifest SHA-256: e2a14f3e1cb21ecad8a72b753ea53b6052bb407d36f2489e5e56debafb3f0c64.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js deps`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dependencies | 11 | 0 | 0 | 9 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |

Scenario totals: 20 total (20 completed = 11 positive [11 expected findings] + 9 negative [9 TN + 0 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 0 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

None.

## False-positive and false-negative identities

None.
