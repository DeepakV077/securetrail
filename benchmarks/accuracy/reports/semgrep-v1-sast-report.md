# Accuracy benchmark: Semgrep CE

Corpus version: 1.0.0. Tool version: 1.187.0. Rule set: njsscan-lgpl3@7cf982f07d1b.
Manifest SHA-256: e527917c7e15bbd38bc78a4df12cc5300abc11da5cdec3b179181bfce72ace8a.
Environment: win32, v24.5.0. Reproduction: `node benchmarks/accuracy/run-competitors.js sast`.

| Category | TP | FP | FN | TN | Precision | Recall | F1 | Coverage | Complete |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sast | 6 | 2 | 27 | 20 | 75.0% | 18.2% | 29.3% | 100.0% | 100.0% |

Scenario totals: 60 total (55 completed = 33 positive [33 expected findings] + 22 negative [20 TN + 2 FP scenarios]; 0 incomplete; 0 failed; 0 unavailable; 5 unsupported).
Partial findings from non-completed scenarios excluded from completed precision/recall/F1: 0 TP, 0 FP.
Out-of-scope findings excluded from capability-specific accuracy counts: 0.

## Incomplete, failed, unsupported, and unavailable scenarios

- sast-prototype-pollution-assign-proto-key: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-explicit-key-rejection: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-nested-merge: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-null-prototype-dictionary: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED
- sast-prototype-pollution-object-assign-json: unsupported/unsupported — CAPABILITY_NOT_SUPPORTED

## False-positive and false-negative identities

- sast-command-injection-exec-interpolation false negatives: `["sast-command-injection-exec-interpolation","sast","command-injection","fixture.js",1,null,[]]`
- sast-command-injection-execsync-alias false negatives: `["sast-command-injection-execsync-alias","sast","command-injection","fixture.js",1,null,[]]`
- sast-command-injection-spawn-shell-true false negatives: `["sast-command-injection-spawn-shell-true","sast","command-injection","fixture.js",1,null,[]]`
- sast-cross-site-scripting-inner-html-request false negatives: `["sast-cross-site-scripting-inner-html-request","sast","cross-site-scripting","fixture.js",1,null,[]]`
- sast-cross-site-scripting-react-dangerous-html false negatives: `["sast-cross-site-scripting-react-dangerous-html","sast","cross-site-scripting","fixture.js",1,null,[]]`
- sast-cross-site-scripting-vue-script-template false negatives: `["sast-cross-site-scripting-vue-script-template","sast","cross-site-scripting","fixture.vue",2,null,[]]`
- sast-dynamic-code-execution-eval-request false negatives: `["sast-dynamic-code-execution-eval-request","sast","dynamic-code-execution","fixture.js",1,null,[]]`
- sast-dynamic-code-execution-new-function-body false negatives: `["sast-dynamic-code-execution-new-function-body","sast","dynamic-code-execution","fixture.js",1,null,[]]`
- sast-dynamic-code-execution-vm-context false negatives: `["sast-dynamic-code-execution-vm-context","sast","dynamic-code-execution","fixture.js",1,null,[]]`
- sast-insecure-randomness-math-random-animation false positives: `["sast-insecure-randomness-math-random-animation","sast","insecure-randomness","fixture.js",1,27,[]]`
- sast-insecure-security-configuration-cookie-http-only-disabled false negatives: `["sast-insecure-security-configuration-cookie-http-only-disabled","sast","insecure-security-configuration","fixture.js",1,null,[]]`
- sast-insecure-security-configuration-cors-wildcard-credentials false negatives: `["sast-insecure-security-configuration-cors-wildcard-credentials","sast","insecure-security-configuration","fixture.js",1,null,[]]`
- sast-insecure-security-configuration-tls-verification-disabled false negatives: `["sast-insecure-security-configuration-tls-verification-disabled","sast","insecure-security-configuration","fixture.js",1,null,[]]`
- sast-path-traversal-read-file-request false negatives: `["sast-path-traversal-read-file-request","sast","path-traversal","fixture.ts",1,null,[]]`
- sast-path-traversal-send-file-request false negatives: `["sast-path-traversal-send-file-request","sast","path-traversal","fixture.ts",1,null,[]]`
- sast-path-traversal-svelte-server-route false negatives: `["sast-path-traversal-svelte-server-route","sast","path-traversal","fixture.svelte",2,null,[]]`
- sast-server-side-request-forgery-astro-frontmatter-url false negatives: `["sast-server-side-request-forgery-astro-frontmatter-url","sast","server-side-request-forgery","fixture.astro",2,null,[]]`
- sast-server-side-request-forgery-axios-url-alias false negatives: `["sast-server-side-request-forgery-axios-url-alias","sast","server-side-request-forgery","fixture.js",1,null,[]]`
- sast-server-side-request-forgery-fetch-request-url false negatives: `["sast-server-side-request-forgery-fetch-request-url","sast","server-side-request-forgery","fixture.js",1,null,[]]`
- sast-sql-injection-body-alias-flow false negatives: `["sast-sql-injection-body-alias-flow","sast","sql-injection","fixture.js",1,null,[]]`
- sast-sql-injection-cross-module-flow false negatives: `["sast-sql-injection-cross-module-flow","sast","sql-injection","src/sink.ts",1,null,[]]`
- sast-sql-injection-request-concatenation false negatives: `["sast-sql-injection-request-concatenation","sast","sql-injection","fixture.js",1,null,[]]`
- sast-unsafe-deserialization-node-serialize false negatives: `["sast-unsafe-deserialization-node-serialize","sast","unsafe-deserialization","fixture.js",1,null,[]]`
- sast-unsafe-deserialization-yaml-unsafe-alias false negatives: `["sast-unsafe-deserialization-yaml-unsafe-alias","sast","unsafe-deserialization","fixture.js",1,null,[]]`
- sast-unsafe-deserialization-yaml-unsafe-load false negatives: `["sast-unsafe-deserialization-yaml-unsafe-load","sast","unsafe-deserialization","fixture.js",1,null,[]]`
- sast-unsafe-redirect-allowlisted-redirect false positives: `["sast-unsafe-redirect-allowlisted-redirect","sast","unsafe-redirect","fixture.js",1,22,[]]`
- sast-unsafe-redirect-redirect-function-parameter false negatives: `["sast-unsafe-redirect-redirect-function-parameter","sast","unsafe-redirect","fixture.js",1,null,[]]`
- sast-unsafe-redirect-window-location false negatives: `["sast-unsafe-redirect-window-location","sast","unsafe-redirect","fixture.js",1,null,[]]`
- sast-weak-cryptography-legacy-create-cipher false negatives: `["sast-weak-cryptography-legacy-create-cipher","sast","weak-cryptography","fixture.js",1,null,[]]`
