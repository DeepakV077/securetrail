# Accuracy benchmark: Gitleaks

Corpus version: 1.1.0. Tool version: 8.30.1. Rule set: bundled-defaults@8.30.1.
Manifest SHA-256: ab7210a139a663a3d7f27a9cd35bce52157416abdb6eb6a580515008f94aacac.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js secret-supplement-v1.1`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| secrets | 7 | 2 | 1 | 7 | 77.8% | 87.5% | 82.4% | 100.0% | 100.0% |

Scenario totals: 16 total (16 completed = 8 positive [8 expected findings] + 8 negative [7 TN + 1 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 0 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

None.

## False-positive and false-negative identities

- secret-format-database-uri-high-entropy false negatives: `["secret-format-database-uri-high-entropy","secrets","credential-exposure","config/database.env",1,null,[]]`
- secret-format-gitlab-pat-high-entropy false positives: `["secret-format-gitlab-pat-high-entropy","secrets","credential-exposure","deploy/settings.json",1,4,[]]`
- secret-format-public-anon-identifier false positives: `["secret-format-public-anon-identifier","secrets","credential-exposure","config/public.env",1,19,[]]`
