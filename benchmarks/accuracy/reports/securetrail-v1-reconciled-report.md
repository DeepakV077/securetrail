# Accuracy benchmark: SecureTrail

Corpus version: 1.0.0. Tool version: 1.2.1. Rule set: sha256:f53d10f2a13aee7d6d0e26ad0ab881ed38e6620558c82277945603dc8059c942.
Manifest SHA-256: ca46988f8989d39a292147e12918073689295608b44c3d1e0f3ad555678b9dc3.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-securetrail.js securetrail-v1-final2-results.json`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| dependencies | 16 | 1 | 3 | 11 | 94.1% | 84.2% | 88.9% | 78.9% | 78.9% |
| environment | 11 | 2 | 16 | 12 | 84.6% | 40.7% | 55.0% | 100.0% | 100.0% |
| sast | 26 | 2 | 3 | 20 | 92.9% | 89.7% | 91.2% | 92.7% | 92.7% |
| secrets | 13 | 3 | 24 | 21 | 81.3% | 35.1% | 49.1% | 100.0% | 100.0% |

Scenario totals: 200 total (179 completed = 111 positive [112 expected findings] + 68 negative [64 TN + 4 FP scenarios]; 12 incomplete; 0 failed; 0 unavailable; 9 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 2 TP, 2 FP.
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
- dep-pypi-advisory-partial-response: supported/incomplete — VULN_LOOKUP_PARTIAL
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

## False-positive and false-negative identities

- dep-npm-malformed-lockfile false negatives: `["dep-npm-malformed-lockfile","dependencies","malformed-lockfile","package-lock.json",1,null,[]]`
- dep-npm-missing-lockfile false negatives: `["dep-npm-missing-lockfile","dependencies","missing-lockfile","package.json",1,null,[]]`
- dep-npm-unresolved-range false positives: `["dep-npm-unresolved-range","dependencies","unresolved-version","package.json",1,null,[]]`
- dep-npm-vuln-transitive false positives: `["dep-npm-vuln-transitive","dependencies","known-vulnerability","package-lock.json",1,null,["ghsa-syn-4d540f5b78","osv-synth-4d540f5b78"]]`
- dep-pypi-vuln-normalized-name false negatives: `["dep-pypi-vuln-normalized-name","dependencies","known-vulnerability","requirements.txt",1,null,["ghsa-syn-6c1ca2e32a","osv-synth-6c1ca2e32a"]]`
- env-allow-all-ip-range false negatives: `["env-allow-all-ip-range","environment","env-018",".env",1,null,[]]`
- env-astro-public-api-secret false negatives: `["env-astro-public-api-secret","environment","env-011",".env",1,null,[]]`
- env-auth-disabled false negatives: `["env-auth-disabled","environment","env-017",".env",1,null,[]]`
- env-client-server-env-misuse false negatives: `["env-client-server-env-misuse","environment","env-025","src/components/page.js",1,null,[]]`
- env-duplicate-env-declarations false positives: `["env-duplicate-env-declarations","environment","env-021",".env",1,null,[]]`
- env-duplicate-env-declarations false negatives: `["env-duplicate-env-declarations","environment","env-021",".env",2,null,[]]`
- env-env-file-hardcoded-password false negatives: `["env-env-file-hardcoded-password","environment","env-004",".env",1,null,[]]`
- env-next-public-payment-secret false negatives: `["env-next-public-payment-secret","environment","env-008",".env",1,null,[]]`
- env-nuxt-public-service-token false negatives: `["env-nuxt-public-service-token","environment","env-010",".env",1,null,[]]`
- env-react-public-signing-key false negatives: `["env-react-public-signing-key","environment","env-009",".env",1,null,[]]`
- env-required-reference-absent false negatives: `["env-required-reference-absent","environment","env-022","src/auth.js",1,null,[]]`
- env-required-value-empty false negatives: `["env-required-value-empty","environment","env-022",".env",1,null,[]]`
- env-template-key-not-in-active-env false negatives: `["env-template-key-not-in-active-env","environment","env-019",".env.example",1,null,[]]`
- env-unused-active-variable false negatives: `["env-unused-active-variable","environment","env-020",".env",1,null,[]]`
- env-vite-public-private-key false negatives: `["env-vite-public-private-key","environment","env-007",".env",1,null,[]]`
- env-vite-public-server-secret-alias false negatives: `["env-vite-public-server-secret-alias","environment","env-007",".env",1,null,[]]`
- env-weak-cookie-default false positives: `["env-weak-cookie-default","environment","env-016",".env",2,null,[]]`
- env-workspace-production-override false negatives: `["env-workspace-production-override","environment","env-024","packages/api/.env.production",1,null,[]]`
- sast-command-injection-spawn-shell-true false negatives: `["sast-command-injection-spawn-shell-true","sast","command-injection","fixture.js",1,null,[]]`
- sast-server-side-request-forgery-astro-frontmatter-url false positives: `["sast-server-side-request-forgery-astro-frontmatter-url","sast","server-side-request-forgery","fixture.astro",3,7,[]]`
- sast-server-side-request-forgery-fixed-origin-path false positives: `["sast-server-side-request-forgery-fixed-origin-path","sast","server-side-request-forgery","fixture.js",1,31,[]]`
- sast-unsafe-redirect-allowlisted-redirect false positives: `["sast-unsafe-redirect-allowlisted-redirect","sast","unsafe-redirect","fixture.js",1,97,[]]`
- sast-unsafe-redirect-redirect-function-parameter false negatives: `["sast-unsafe-redirect-redirect-function-parameter","sast","unsafe-redirect","fixture.js",1,null,[]]`
- sast-unsafe-redirect-window-location false negatives: `["sast-unsafe-redirect-window-location","sast","unsafe-redirect","fixture.js",1,null,[]]`
- sec-anthropic-key false negatives: `["sec-anthropic-key","secrets","credential-exposure","services/model.ts",1,null,[]]`
- sec-aws-access-id false negatives: `["sec-aws-access-id","secrets","credential-exposure","config/aws.ts",1,null,[]]`
- sec-bearer-authorization false negatives: `["sec-bearer-authorization","secrets","credential-exposure","clients/internal.ts",1,null,[]]`
- sec-computed-literal-concat false negatives: `["sec-computed-literal-concat","secrets","credential-exposure","config/fragments.js",1,null,[]]`
- sec-docker-build-arg-secret false negatives: `["sec-docker-build-arg-secret","secrets","credential-exposure","containers/Dockerfile",1,null,[]]`
- sec-dotenv-production-secret false negatives: `["sec-dotenv-production-secret","secrets","credential-exposure","config/.env.production",1,null,[]]`
- sec-duplicate-occurrences false negatives: `["sec-duplicate-occurrences","secrets","credential-exposure","config/duplicates.ts",1,null,[]]`, `["sec-duplicate-occurrences","secrets","credential-exposure","config/duplicates.ts",2,null,[]]`
- sec-example-domain-uri false positives: `["sec-example-domain-uri","secrets","credential-exposure","docs/database.md",1,14,[]]`
- sec-gcp-service-account-secret false negatives: `["sec-gcp-service-account-secret","secrets","credential-exposure","cloud/gcp.env",1,null,[]]`
- sec-generic-api-token false negatives: `["sec-generic-api-token","secrets","credential-exposure","clients/payment.js",1,null,[]]`
- sec-github-pat false negatives: `["sec-github-pat","secrets","credential-exposure","ci/release.yml",1,null,[]]`
- sec-gitlab-project-token false negatives: `["sec-gitlab-project-token","secrets","credential-exposure","deploy/settings.json",1,null,[]]`
- sec-jwt-inline false negatives: `["sec-jwt-inline","secrets","credential-exposure","auth/test-fixture.json",1,null,[]]`
- sec-jwt-template-literal false negatives: `["sec-jwt-template-literal","secrets","credential-exposure","auth/template.js",1,null,[]]`
- sec-multiline-doc-placeholder false positives: `["sec-multiline-doc-placeholder","secrets","credential-exposure","docs/configuration.md",1,1,[]]`, `["sec-multiline-doc-placeholder","secrets","credential-exposure","docs/configuration.md",1,14,[]]`
- sec-multiline-secret-assignment false negatives: `["sec-multiline-secret-assignment","secrets","credential-exposure","config/multiline.env",1,null,[]]`
- sec-npm-publish-token false negatives: `["sec-npm-publish-token","secrets","credential-exposure","release/.npmrc",1,null,[]]`
- sec-openai-key false negatives: `["sec-openai-key","secrets","credential-exposure","services/ai.ts",1,null,[]]`
- sec-sendgrid-api-key false negatives: `["sec-sendgrid-api-key","secrets","credential-exposure","mail/provider.ts",1,null,[]]`
- sec-slack-bot-token false negatives: `["sec-slack-bot-token","secrets","credential-exposure","ops/notify.js",1,null,[]]`
- sec-slack-webhook false negatives: `["sec-slack-webhook","secrets","credential-exposure","ops/alerts.yml",1,null,[]]`
- sec-stripe-live-secret false negatives: `["sec-stripe-live-secret","secrets","credential-exposure","billing/config.ts",1,null,[]]`
- sec-supabase-service-role false negatives: `["sec-supabase-service-role","secrets","credential-exposure","backend/supabase.ts",1,null,[]]`
- sec-twilio-auth-token false negatives: `["sec-twilio-auth-token","secrets","credential-exposure","sms/client.ts",1,null,[]]`
- sec-yaml-deployment-secret false negatives: `["sec-yaml-deployment-secret","secrets","credential-exposure","deploy/app.yml",1,null,[]]`
