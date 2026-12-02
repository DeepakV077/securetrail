# Accuracy benchmark: SecureTrail

Corpus version: 1.1.0. Tool version: 1.2.1. Rule set: sha256:f53d10f2a13aee7d6d0e26ad0ab881ed38e6620558c82277945603dc8059c942.
Manifest SHA-256: ab7210a139a663a3d7f27a9cd35bce52157416abdb6eb6a580515008f94aacac.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js secret-supplement-v1.1`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| secrets | 7 | 4 | 1 | 5 | 63.6% | 87.5% | 73.7% | 100.0% | 100.0% |

Scenario totals: 16 total (16 completed = 8 positive [8 expected findings] + 8 negative [5 TN + 3 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 0 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

None.

## False-positive and false-negative identities

- secret-format-aws-secret-key-high-entropy false positives: `["secret-format-aws-secret-key-high-entropy","secrets","credential-exposure","cloud/credentials.env",1,19,[]]`
- secret-format-github-pat-high-entropy false negatives: `["secret-format-github-pat-high-entropy","secrets","credential-exposure","config/release.yml",1,null,[]]`
- secret-format-low-entropy-test-password false positives: `["secret-format-low-entropy-test-password","secrets","credential-exposure","tests/auth.spec.ts",1,7,[]]`
- secret-format-public-anon-identifier false positives: `["secret-format-public-anon-identifier","secrets","credential-exposure","config/public.env",1,19,[]]`
- secret-format-runtime-env-reference false positives: `["secret-format-runtime-env-reference","secrets","credential-exposure","config/service.toml",1,1,[]]`
