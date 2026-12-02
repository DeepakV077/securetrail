# Accuracy benchmark: SecureTrail

Corpus version: 1.0.0. Tool version: 1.2.1. Rule set: sha256:f53d10f2a13aee7d6d0e26ad0ab881ed38e6620558c82277945603dc8059c942.
Manifest SHA-256: 1ca9a85a1964f46b67a92403b89efba7f53773a9d06b5f60b6ce816a547a7d19.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js secret-supplement`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| secrets | 1 | 10 | 7 | 5 | 9.1% | 12.5% | 10.5% | 100.0% | 100.0% |

Scenario totals: 16 total (16 completed = 8 positive [8 expected findings] + 8 negative [5 TN + 3 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 0 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

None.

## False-positive and false-negative identities

- secret-format-aws-secret-key-high-entropy false positives: `["secret-format-aws-secret-key-high-entropy","secrets","credential-exposure","cloud/credentials.env",1,19,[]]`
- secret-format-database-uri-high-entropy false positives: `["secret-format-database-uri-high-entropy","secrets","credential-exposure","config/database.env",1,14,[]]`
- secret-format-database-uri-high-entropy false negatives: `["secret-format-database-uri-high-entropy","secrets","credential-exposure","config/database.env",2,null,[]]`
- secret-format-github-pat-high-entropy false negatives: `["secret-format-github-pat-high-entropy","secrets","credential-exposure","config/release.yml",2,null,[]]`
- secret-format-gitlab-pat-high-entropy false positives: `["secret-format-gitlab-pat-high-entropy","secrets","credential-exposure","deploy/settings.json",1,21,[]]`
- secret-format-gitlab-pat-high-entropy false negatives: `["secret-format-gitlab-pat-high-entropy","secrets","credential-exposure","deploy/settings.json",2,null,[]]`
- secret-format-low-entropy-test-password false positives: `["secret-format-low-entropy-test-password","secrets","credential-exposure","tests/auth.spec.ts",1,7,[]]`
- secret-format-public-anon-identifier false positives: `["secret-format-public-anon-identifier","secrets","credential-exposure","config/public.env",1,19,[]]`
- secret-format-runtime-env-reference false positives: `["secret-format-runtime-env-reference","secrets","credential-exposure","config/service.toml",1,1,[]]`
- secret-format-sendgrid-key-high-entropy false positives: `["secret-format-sendgrid-key-high-entropy","secrets","credential-exposure","mail/provider.yml",1,1,[]]`
- secret-format-sendgrid-key-high-entropy false negatives: `["secret-format-sendgrid-key-high-entropy","secrets","credential-exposure","mail/provider.yml",2,null,[]]`
- secret-format-slack-bot-token-high-entropy false positives: `["secret-format-slack-bot-token-high-entropy","secrets","credential-exposure","ops/notify.ts",1,18,[]]`
- secret-format-slack-bot-token-high-entropy false negatives: `["secret-format-slack-bot-token-high-entropy","secrets","credential-exposure","ops/notify.ts",2,null,[]]`
- secret-format-slack-webhook-high-entropy false positives: `["secret-format-slack-webhook-high-entropy","secrets","credential-exposure","ops/alerts.yml",1,11,[]]`
- secret-format-slack-webhook-high-entropy false negatives: `["secret-format-slack-webhook-high-entropy","secrets","credential-exposure","ops/alerts.yml",2,null,[]]`
- secret-format-stripe-secret-high-entropy false positives: `["secret-format-stripe-secret-high-entropy","secrets","credential-exposure","billing/provider.ts",1,23,[]]`
- secret-format-stripe-secret-high-entropy false negatives: `["secret-format-stripe-secret-high-entropy","secrets","credential-exposure","billing/provider.ts",2,null,[]]`
