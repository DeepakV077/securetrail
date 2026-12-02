# Accuracy benchmark: Trivy (Secrets)

Corpus version: 1.0.0. Tool version: 0.76.2. Rule set: builtin-secret-rules@0.76.2.
Manifest SHA-256: af34895fb8b4f21734a9b6eb23b6488f39f5108c76a940ccb85a1f5a7a06d5da.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js secrets`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| secrets | 4 | 0 | 33 | 23 | 100.0% | 10.8% | 19.5% | 100.0% | 100.0% |

Scenario totals: 60 total (59 completed = 36 positive [37 expected findings] + 23 negative [23 TN + 0 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 1 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

- sec-runtime-fragment-construction: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED

## False-positive and false-negative identities

- sec-anthropic-key false negatives: `["sec-anthropic-key","secrets","credential-exposure","services/model.ts",1,null,[]]`
- sec-aws-access-id false negatives: `["sec-aws-access-id","secrets","credential-exposure","config/aws.ts",1,null,[]]`
- sec-azure-client-secret false negatives: `["sec-azure-client-secret","secrets","credential-exposure","cloud/azure.json",1,null,[]]`
- sec-base64-secret false negatives: `["sec-base64-secret","secrets","credential-exposure","crypto/encoded.ts",1,null,[]]`
- sec-bearer-authorization false negatives: `["sec-bearer-authorization","secrets","credential-exposure","clients/internal.ts",1,null,[]]`
- sec-ci-deploy-secret false negatives: `["sec-ci-deploy-secret","secrets","credential-exposure","ci/pipeline.yml",1,null,[]]`
- sec-computed-literal-concat false negatives: `["sec-computed-literal-concat","secrets","credential-exposure","config/fragments.js",1,null,[]]`
- sec-database-mongodb-uri false negatives: `["sec-database-mongodb-uri","secrets","credential-exposure","config/mongo.ts",1,null,[]]`
- sec-database-mysql-uri false negatives: `["sec-database-mysql-uri","secrets","credential-exposure","config/mysql.json",1,null,[]]`
- sec-database-postgres-uri false negatives: `["sec-database-postgres-uri","secrets","credential-exposure","config/database.env",1,null,[]]`
- sec-database-redis-uri false negatives: `["sec-database-redis-uri","secrets","credential-exposure","config/cache.env",1,null,[]]`
- sec-docker-build-arg-secret false negatives: `["sec-docker-build-arg-secret","secrets","credential-exposure","containers/Dockerfile",1,null,[]]`
- sec-dotenv-production-secret false negatives: `["sec-dotenv-production-secret","secrets","credential-exposure","config/.env.production",1,null,[]]`
- sec-duplicate-occurrences false negatives: `["sec-duplicate-occurrences","secrets","credential-exposure","config/duplicates.ts",1,null,[]]`, `["sec-duplicate-occurrences","secrets","credential-exposure","config/duplicates.ts",2,null,[]]`
- sec-gcp-service-account-secret false negatives: `["sec-gcp-service-account-secret","secrets","credential-exposure","cloud/gcp.env",1,null,[]]`
- sec-generic-api-token false negatives: `["sec-generic-api-token","secrets","credential-exposure","clients/payment.js",1,null,[]]`
- sec-generic-client-secret false negatives: `["sec-generic-client-secret","secrets","credential-exposure","config/oauth.yaml",1,null,[]]`
- sec-hex-signing-secret false negatives: `["sec-hex-signing-secret","secrets","credential-exposure","crypto/key.ts",1,null,[]]`
- sec-jwt-inline false negatives: `["sec-jwt-inline","secrets","credential-exposure","auth/test-fixture.json",1,null,[]]`
- sec-jwt-template-literal false negatives: `["sec-jwt-template-literal","secrets","credential-exposure","auth/template.js",1,null,[]]`
- sec-multiline-secret-assignment false negatives: `["sec-multiline-secret-assignment","secrets","credential-exposure","config/multiline.env",1,null,[]]`
- sec-npm-publish-token false negatives: `["sec-npm-publish-token","secrets","credential-exposure","release/.npmrc",1,null,[]]`
- sec-openai-key false negatives: `["sec-openai-key","secrets","credential-exposure","services/ai.ts",1,null,[]]`
- sec-password-assignment false negatives: `["sec-password-assignment","secrets","credential-exposure","legacy/auth.ts",1,null,[]]`
- sec-private-key-marker false negatives: `["sec-private-key-marker","secrets","credential-exposure","keys/fixture.pem",1,null,[]]`
- sec-sendgrid-api-key false negatives: `["sec-sendgrid-api-key","secrets","credential-exposure","mail/provider.ts",1,null,[]]`
- sec-slack-bot-token false negatives: `["sec-slack-bot-token","secrets","credential-exposure","ops/notify.js",1,null,[]]`
- sec-ssh-private-key-marker false negatives: `["sec-ssh-private-key-marker","secrets","credential-exposure","keys/deploy.txt",1,null,[]]`
- sec-supabase-service-role false negatives: `["sec-supabase-service-role","secrets","credential-exposure","backend/supabase.ts",1,null,[]]`
- sec-test-fixture-secret false negatives: `["sec-test-fixture-secret","secrets","credential-exposure","tests/fixtures/payment.ts",1,null,[]]`
- sec-twilio-auth-token false negatives: `["sec-twilio-auth-token","secrets","credential-exposure","sms/client.ts",1,null,[]]`
- sec-yaml-deployment-secret false negatives: `["sec-yaml-deployment-secret","secrets","credential-exposure","deploy/app.yml",1,null,[]]`
