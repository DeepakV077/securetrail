'use strict';

// Fixtures are inert source snippets: adapters parse/scan them but never execute them.
const families = [
  {
    category: 'sql-injection', name: 'SQL injection', severity: 'critical', language: 'javascript', framework: 'express',
    cases: [
      ['request-concatenation', 'positive', 'async function h(req){ return db.query("SELECT * FROM users WHERE id=" + req.query.id); }', 'Request-controlled text is concatenated into SQL syntax, so input can alter the query structure.'],
      ['body-alias-flow', 'positive', 'function h(req){ const value=req.body.name; const alias=value; return db.query(`SELECT * FROM users WHERE name="${alias}"`); }', 'An alias preserves request taint through a local variable into an interpolated SQL query.'],
      ['cross-module-flow', 'positive', 'import { getIdentifier } from "./source"; function h(req){ const id=getIdentifier(req); return db.query("SELECT * FROM t WHERE id=" + id); }', 'A request parameter crosses a module boundary through an imported helper and reaches a SQL construction sink.'],
      ['parameterized-query', 'negative', 'function h(req){ return db.query("SELECT * FROM users WHERE id=?", [req.query.id]); }', 'The request value is passed as a parameter and does not alter the SQL statement syntax.'],
      ['constant-query', 'negative', 'function h(){ return db.query("SELECT id FROM users WHERE active=true"); }', 'The query is a fixed literal with no external data flow.'],
    ],
  },
  {
    category: 'command-injection', name: 'Command injection', severity: 'critical', language: 'javascript', framework: 'node',
    cases: [
      ['exec-interpolation', 'positive', 'function h(req){ return child.exec("convert " + req.query.file); }', 'Untrusted request input is concatenated into a shell command string.'],
      ['execSync-alias', 'positive', 'function h(req){ const arg=req.body.name; return child.execSync(`tool ${arg}`); }', 'An aliased body parameter reaches a shell-interpreted synchronous command.'],
      ['spawn-shell-true', 'positive', 'function h(req){ return child.spawn("tool", [req.query.arg], {shell:true}); }', 'A tainted argument is interpreted through a shell because the spawn option enables shell parsing.'],
      ['execFile-argv', 'negative', 'function h(req){ return child.execFile("tool", [req.query.arg], {shell:false}); }', 'The executable and argument boundary is preserved without shell interpolation.'],
      ['constant-command', 'negative', 'function h(){ return child.execFile("tool", ["--version"]); }', 'The process invocation uses fixed operator-authored arguments and no untrusted input.'],
    ],
  },
  {
    category: 'path-traversal', name: 'Path traversal', severity: 'high', language: 'typescript', framework: 'node',
    cases: [
      ['read-file-request', 'positive', 'function h(req: any){ return fs.readFileSync(path.join(root, req.query.name)); }', 'A request-controlled path segment reaches a file read without containment validation.'],
      ['send-file-request', 'positive', 'function h(req: any,res: any){ return res.sendFile(req.params.path, {root: "/srv/public"}); }', 'An externally supplied path selects a file sent from the server filesystem.'],
      ['svelte-server-route', 'positive', '<script lang="ts">\nexport async function load({url}: any){ const name=url.searchParams.get("file"); return fs.readFile(path.resolve(base,name)); }\n</script>', 'A SvelteKit server load function passes a query-controlled path to a filesystem read without containment validation.'],
      ['fixed-resource', 'negative', 'function h(){ return fs.readFileSync(path.join(root, "welcome.txt")); }', 'The file name is a fixed application resource and cannot be selected by a caller.'],
      ['validated-enum', 'negative', 'function h(req: any){ const files={help:"help.txt",terms:"terms.txt"}; return fs.readFileSync(path.join(root, files[req.query.page] || "help.txt")); }', 'A finite application-owned mapping constrains user selection to known resource names.'],
    ],
  },
  {
    category: 'cross-site-scripting', name: 'Cross-site scripting', severity: 'high', language: 'javascript', framework: 'browser',
    cases: [
      ['inner-html-request', 'positive', 'function render(req,el){ el.innerHTML=req.query.html; }', 'Untrusted query data is assigned directly to an HTML-parsing DOM sink.'],
      ['react-dangerous-html', 'positive', 'function View(props){ return <div dangerouslySetInnerHTML={{__html:props.content}} />; }', 'Dynamic component data reaches React’s explicit raw-HTML rendering prop.'],
      ['vue-script-template', 'positive', '<template><div /></template>\n<script>function render(route, el){ el.innerHTML=route.query.value; }</script>', 'An embedded Vue script assigns route-controlled content to innerHTML.'],
      ['dompurify-sanitized', 'negative', 'function render(req,el){ el.innerHTML=DOMPurify.sanitize(req.query.html); }', 'The HTML flow passes through the recognized context-appropriate DOMPurify sanitizer.'],
      ['text-content', 'negative', 'function render(req,el){ el.textContent=req.query.text; }', 'The browser inserts caller data as text rather than parsing it as markup.'],
    ],
  },
  {
    category: 'server-side-request-forgery', name: 'Server-side request forgery', severity: 'high', language: 'javascript', framework: 'express',
    cases: [
      ['fetch-request-url', 'positive', 'async function h(req){ return fetch(req.query.url); }', 'A remote caller controls the URL requested by the server.'],
      ['axios-url-alias', 'positive', 'async function h(req){ const target=req.body.endpoint; return axios.get(target); }', 'An alias of request data reaches an outbound HTTP client URL.'],
      ['astro-frontmatter-url', 'positive', '---\nconst target = Astro.url.searchParams.get("target");\nawait fetch(target);\n---', 'Astro server-side frontmatter passes a request-controlled URL into an outbound network request.'],
      ['fixed-origin-path', 'negative', 'async function h(req){ return fetch("https://api.example.invalid/items/" + encodeURIComponent(req.params.id)); }', 'Only an encoded identifier varies under a fixed trusted origin and path prefix.'],
      ['static-health-check', 'negative', 'async function h(){ return fetch("https://status.example.invalid/health"); }', 'The outbound destination is a fixed static endpoint.'],
    ],
  },
  {
    category: 'unsafe-redirect', name: 'Unsafe redirect', severity: 'medium', language: 'javascript', framework: 'express',
    cases: [
      ['redirect-query', 'positive', 'function h(req,res){ return res.redirect(req.query.next); }', 'A caller controls the redirect destination and can send users to an attacker-selected site.'],
      ['window-location', 'positive', 'function h(route){ window.location=route.query.returnTo; }', 'Route-controlled data selects a browser navigation destination.'],
      ['redirect-function-parameter', 'positive', 'function go(res,target){ return res.redirect(target); } function h(req,res){ return go(res,req.body.next); }', 'External redirect input crosses a function argument into a server redirect sink.'],
      ['fixed-relative-redirect', 'negative', 'function h(res){ return res.redirect("/account"); }', 'The redirect target is a fixed same-origin relative path.'],
      ['allowlisted-redirect', 'negative', 'function h(req,res){ const target=allowedOrigins.has(req.query.next)?req.query.next:"/"; return res.redirect(target); }', 'The destination is checked against an explicit application allowlist before use.'],
    ],
  },
  {
    category: 'unsafe-deserialization', name: 'Unsafe deserialization', severity: 'high', language: 'javascript', framework: 'node',
    cases: [
      ['node-serialize', 'positive', 'function h(req){ return serialize.unserialize(req.body.payload); }', 'Attacker-controlled bytes reach an API that reconstructs executable object state.'],
      ['yaml-unsafe-load', 'positive', 'function h(req){ return yaml.load(req.body.document); }', 'Untrusted YAML is deserialized without a constrained safe schema.'],
      ['yaml-unsafe-alias', 'positive', 'function h(req){ const doc=req.body.document; return yaml.load(doc); }', 'An aliased request document reaches the unsafe YAML loader.'],
      ['json-parse', 'negative', 'function h(req){ return JSON.parse(req.body.json); }', 'JSON parsing produces data and does not invoke object reconstruction hooks.'],
      ['yaml-safe-schema', 'negative', 'function h(req){ return yaml.load(req.body.document,{schema:yaml.JSON_SCHEMA}); }', 'The YAML parser is configured with a data-only schema.'],
    ],
  },
  {
    category: 'dynamic-code-execution', name: 'Dynamic code execution', severity: 'critical', language: 'javascript', framework: 'node',
    cases: [
      ['eval-request', 'positive', 'function h(req){ return eval(req.query.expression); }', 'External input is evaluated as JavaScript source code.'],
      ['new-function-body', 'positive', 'function h(req){ return new Function(req.body.source)(); }', 'A caller-supplied string becomes the body of a dynamically compiled function.'],
      ['vm-context', 'positive', 'function h(req){ return vm.runInNewContext(req.query.code,{}); }', 'Untrusted request text is passed to a JavaScript virtual-machine evaluator.'],
      ['json-data-parse', 'negative', 'function h(req){ return JSON.parse(req.body.value); }', 'Input is decoded as JSON data rather than compiled or evaluated as source.'],
      ['static-dispatch', 'negative', 'function h(req){ const actions={read:readOnly,help:showHelp}; return actions[req.query.action]?.(); }', 'An input key selects from a fixed dispatch table and is never interpreted as code.'],
    ],
  },
  {
    category: 'weak-cryptography', name: 'Weak cryptography', severity: 'high', language: 'javascript', framework: 'node',
    cases: [
      ['md5-password', 'positive', 'function hash(password){ return crypto.createHash("md5").update(password).digest("hex"); }', 'MD5 is used in a password-derived value where collision resistance and password hashing matter.'],
      ['sha1-signature', 'positive', 'function sign(data){ return crypto.createHash("sha1").update(data).digest("hex"); }', 'SHA-1 is used to produce a security-sensitive signature digest.'],
      ['legacy-create-cipher', 'positive', 'function encrypt(value,key){ return crypto.createCipher("aes-256-cbc",key); }', 'The deprecated password-based cipher API omits an explicit modern IV/key derivation contract.'],
      ['sha256-content-checksum', 'negative', 'function digest(file){ return crypto.createHash("sha256").update(file).digest("hex"); }', 'SHA-256 is used for a content checksum, not a password or authentication token.'],
      ['aes-gcm-explicit-iv', 'negative', 'function encrypt(data,key,iv){ return crypto.createCipheriv("aes-256-gcm",key,iv); }', 'The code selects an authenticated encryption mode with explicit key and IV inputs.'],
    ],
  },
  {
    category: 'insecure-randomness', name: 'Insecure randomness', severity: 'medium', language: 'javascript', framework: 'node',
    cases: [
      ['math-random-session', 'positive', 'function createSession(){ return Math.random().toString(36); }', 'A predictable general-purpose PRNG generates a session identifier.'],
      ['math-random-reset-token', 'positive', 'function reset(){ const passwordResetToken=Math.random().toString(16); return passwordResetToken; }', 'A security-sensitive reset token is derived from a non-cryptographic PRNG.'],
      ['math-random-nonce', 'positive', 'function nonce(){ const nonce=Math.random(); return nonce; }', 'A nonce used in a security context is generated with predictable randomness.'],
      ['crypto-random-bytes', 'negative', 'function token(){ return crypto.randomBytes(32).toString("hex"); }', 'A cryptographically secure random source creates the token material.'],
      ['math-random-animation', 'negative', 'function jitter(){ return Math.random()*10; }', 'Randomness only controls a non-security animation value.'],
    ],
  },
  {
    category: 'insecure-security-configuration', name: 'Insecure security configuration', severity: 'high', language: 'javascript', framework: 'node',
    cases: [
      ['tls-verification-disabled', 'positive', 'const client=https.request({rejectUnauthorized:false});', 'TLS peer verification is disabled, enabling interception of the protected connection.'],
      ['cookie-http-only-disabled', 'positive', 'res.cookie("session",value,{httpOnly:false,secure:true});', 'A session cookie is readable by script despite carrying authentication state.'],
      ['cors-wildcard-credentials', 'positive', 'app.use(cors({origin:"*",credentials:true}));', 'The CORS policy combines wildcard origin access with credentialed requests.'],
      ['strict-cookie-options', 'negative', 'res.cookie("session",value,{httpOnly:true,secure:true,sameSite:"strict"});', 'The authentication cookie has the expected HttpOnly, Secure, and SameSite protections.'],
      ['cors-explicit-origin', 'negative', 'app.use(cors({origin:["https://app.example.invalid"],credentials:true}));', 'Credentialed CORS access is limited to a fixed trusted origin.'],
    ],
  },
  {
    category: 'prototype-pollution', name: 'Prototype pollution', severity: 'high', language: 'javascript', framework: 'node',
    unsupported: 'SecureTrail has no dedicated prototype-pollution rule in its current supported SAST rule set.',
    cases: [
      ['assign-proto-key', 'unsupported-positive', 'function merge(target,input){ for(const key of Object.keys(input)) target[key]=input[key]; }', 'A generic recursive merge can modify inherited behavior when caller-controlled prototype keys are accepted.'],
      ['object-assign-json', 'unsupported-positive', 'function merge(input){ return Object.assign({},JSON.parse(input)); }', 'Untrusted object keys are copied without a prototype-key exclusion policy.'],
      ['nested-merge', 'unsupported-positive', 'function merge(target,source){ for(const key in source){ target[key]=source[key]; } }', 'The inherited-property iteration and assignment can apply attacker-controlled prototype paths.'],
      ['null-prototype-dictionary', 'unsupported-negative', 'function dictionary(){ return Object.create(null); }', 'The map has no prototype chain to mutate through a special property.'],
      ['explicit-key-rejection', 'unsupported-negative', 'function safe(input){ if(Object.hasOwn(input,"__proto__")) throw Error("invalid key"); return input; }', 'The prototype-mutating key is explicitly rejected before use.'],
    ],
  },
];

function build() {
  const result = [];
  for (const family of families) {
    for (let index = 0; index < family.cases.length; index++) {
      const [suffix, expectation, content, explanation] = family.cases[index];
      const extension = suffix === 'vue-script-template' ? 'vue'
        : suffix === 'svelte-server-route' ? 'svelte'
          : suffix === 'astro-frontmatter-url' ? 'astro' : family.language === 'typescript' ? 'ts' : 'js';
      const file = suffix === 'cross-module-flow' ? 'src/sink.ts' : `fixture.${extension}`;
      const isPositive = expectation === 'positive' || expectation === 'unsupported-positive';
      const unsupported = expectation.startsWith('unsupported-') || Boolean(family.unsupported);
      const codeLine = suffix === 'vue-script-template' || suffix === 'svelte-server-route' || suffix === 'astro-frontmatter-url' ? 2 : 1;
      const wrapped = suffix === 'vue-script-template' || suffix === 'svelte-server-route' || suffix === 'astro-frontmatter-url'
        ? content : `${content}\n`;
      result.push({
        id: `sast-${family.category}-${suffix.toLowerCase()}`,
        split: (result.length + index) % 5 === 0 ? 'held-out' : 'development',
        scanner: 'sast',
        language: family.language,
        framework: family.framework,
        vulnerability: family.name,
        evaluationCategory: family.category,
        expectedFindings: isPositive ? [{ category: family.category, file, line: codeLine }] : [],
        expectedAbsenceOfFindings: isPositive ? null : `No ${family.name} finding is expected: ${explanation}`,
        severityRationale: `${family.severity} severity: ${explanation} Exploitation could affect application data, users, or server trust boundaries.`,
        groundTruthExplanation: explanation,
        capability: unsupported ? 'unsupported' : 'supported',
        ...(unsupported ? { unsupportedReason: family.unsupported || 'This source pattern is not in the current supported SAST rule set.' } : {}),
        fixtures: suffix === 'cross-module-flow'
          ? [
            { path: file, content: `${wrapped}\n` },
            { path: 'src/source.ts', content: 'export function getIdentifier(req:any){ return req.params.id; }\n' },
          ]
          : [{ path: file, content: wrapped }],
      });
    }
  }
  if (families.length !== 12 || result.length !== 60) throw new Error('SAST corpus source composition changed');
  return result;
}

module.exports = { build };
