'use strict';

// Synthetic, inert reproductions of reviewer observations. These do not copy
// either reviewed repository and no fixture code is executed or imported.
const records = [
  ['RF1-01', 'secrets', 'supabase/.env.local', 'Public local Supabase anon JWT-like demo value was reported as critical.', 'A public local-development identifier must not be described as a production service-role credential; privileged service-role material remains a secret.', 'critical must be contextualized', 'M15/M19'],
  ['RF1-02', 'secrets', 'supabase/config.toml', 'TOML env(NAME) substitutions were reported as secrets.', 'A runtime environment reference is not a literal credential.', 'none', 'M15'],
  ['RF1-03', 'secrets', 'supabase/.env.example', 'Commented configuration placeholders were reported as secrets.', 'Commented example placeholders must not be treated as active credentials.', 'none', 'M15'],
  ['RF1-04', 'secrets', 'supabase/src/demo-data.ts', 'Base64 encoded synthetic application data was reported as a secret.', 'Encoding alone does not establish credential semantics.', 'none', 'M15'],
  ['RF1-05', 'secrets', 'supabase/seeds/dev-seed.sql', 'Development-only seed passwords were reported as production secrets.', 'A seeded password can be security relevant, but development scope and placeholder context must affect confidence and remediation.', 'low or medium, context dependent', 'M15/M18/M19'],
  ['RF1-06', 'secrets', 'supabase/tests/scratch-auth.ts', 'Test and scratch credential context was reported inconsistently.', 'Equivalent synthetic values in test/scratch paths should have stable context-aware confidence.', 'context dependent', 'M15/M19'],
  ['RF1-07', 'environment', 'supabase/.env.example', '.env.example was reported with an incorrect runtime-file classification.', 'Example/template files must be distinguished from loaded runtime environment files.', 'informational or none', 'M18'],
  ['RF1-08', 'environment', 'supabase/.env', 'A nonempty environment value was displayed as empty.', 'Value-state reporting must distinguish set/nonempty from empty without exposing the value.', 'informational', 'M18'],
  ['RF1-09', 'sast', 'nextjs/src/client-api.ts', 'A localhost test fallback produced noise.', 'A fixed localhost fallback in browser/client code is not SSRF by itself.', 'none absent a server-side fetch sink', 'M16/M19'],
  ['RF1-10', 'dependencies', 'nextjs/package.json', 'Development dependency exposure was calibrated as production risk.', 'Development-only dependencies must be identified as such; dependency vulnerability remains reported with scope.', 'severity based on dependency/advisory, exposure contextual', 'M17/M19'],
  ['RF1-11', 'dependencies', 'nextjs/package-lock.json', 'Maintenance observations were mixed with vulnerability findings.', 'Inventory, deprecation and remediation notes must remain distinguishable from confirmed vulnerabilities.', 'informational for maintenance', 'M17/M19'],
  ['RF1-12', 'sast', 'nextjs/src/client-fetch.ts', 'Browser-side relative fetch was classified as SSRF.', 'Relative browser fetch without a server-side request sink is not SSRF.', 'none', 'M16'],
  ['RF1-13', 'secrets', 'nextjs/src/recommendation.ts', 'Risk and remediation recommendations were reported as inappropriate.', 'Recommendations must follow the evidence, secret type and development/test scope; do not direct rotation of synthetic values.', 'evidence dependent', 'M19'],
  ['RF2-01', 'secrets', 'flask/config.py', 'A commented placeholder database URI was reported as critical.', 'Commented placeholder connection strings are not active credentials.', 'none', 'M15/M19'],
  ['RF2-02', 'secrets', 'flask/tests/test_auth.py', 'A synthetic Python test password was reported as a live credential.', 'Test fixture credentials should be recognized as synthetic/test context and never prompt real rotation.', 'low or none, context dependent', 'M15/M19'],
  ['RF2-03', 'environment', 'flask/.env.example', '.env.example value-state reporting was incorrect.', 'Template values must not be reported as populated runtime values.', 'informational or none', 'M18'],
  ['RF2-04', 'environment', 'flask/app/config.py', 'Python environment-variable access was missed.', 'Current supported environment scanning must report Python support limits honestly; os.getenv access is a candidate future capability.', 'informational if unsupported', 'M18'],
  ['RF2-05', 'dependencies', 'flask/requirements.txt', 'A Python manifest was reported successfully scanned with zero eligible files.', 'Report inventory eligibility and analyzed count accurately; never imply complete dependency analysis when no eligible file was analyzed.', 'coverage state, not finding severity', 'M17'],
  ['RF2-06', 'sast', 'flask/app/routes.py', 'Python SAST coverage was absent or unclear.', 'Python SAST is not currently claimed; report the language capability limitation explicitly.', 'unsupported capability', 'Roadmap extension / M16 review'],
  ['RF2-07', 'sast', 'flask/app/config.py', 'A Flask SECRET_KEY fallback may be insecure.', 'A constant or weak fallback used for signing is security relevant; confidence depends on whether production can use it.', 'high if production reachable; context dependent', 'M16/M18/M19'],
  ['RF2-08', 'sast', 'flask/templates/profile.html', 'Jinja-embedded JavaScript innerHTML use was missed.', 'Template-embedded script sink analysis is not currently established for Python/Jinja inputs.', 'unsupported until parser capability exists', 'Roadmap extension / M16 review'],
  ['RF2-09', 'sast', 'flask/app/routes.py', 'An unvalidated Flask redirect target was missed.', 'Untrusted redirect targets require allowlist or canonical validation.', 'medium/high if reachable', 'Roadmap extension / M16 review'],
  ['RF2-10', 'sast', 'flask/app/routes.py', 'Unsafe HTML interpolation in a template string was missed.', 'Untrusted interpolation into rendered HTML needs contextual encoding.', 'high if reachable', 'Roadmap extension / M16 review'],
  ['RF2-11', 'sast', 'flask/app/config.py', 'Production debug configuration was not identified.', 'Debug must be disabled in production; environment-specific overrides must be resolved before assigning severity.', 'high if production enabled', 'M18/M19'],
  ['RF2-12', 'sast', 'flask/app/security.py', 'CSRF and forwarded-header trust concerns were reported.', 'These require framework/configuration context and trusted-proxy boundaries; do not infer exploitability from isolated settings alone.', 'context dependent', 'Roadmap extension / M16 review'],
  ['RF2-13', 'sast', 'flask/app/export.py', 'CSV/XLSX formula injection was reported.', 'Untrusted cells beginning with spreadsheet formula markers need safe neutralization before export.', 'medium/high if attacker-controlled', 'Roadmap extension / M16 review'],
  ['RF2-14', 'sast', 'flask/app/documents.py', 'Unsafe document-generation inputs were reported.', 'Template, path and markup sinks need separate validation; the original evidence is required to identify which applies.', 'requires sink-specific evidence', 'Roadmap extension / M16 review'],
  ['RF2-15', 'risk', 'flask/tests/test_auth.py', 'Recommendations reportedly advised rotating synthetic credentials or ignoring legitimate tests.', 'Remediation must not advise rotating synthetic fixture values or suppressing valid tests.', 'recommendation quality', 'M19'],
];

const files = {
  'supabase/.env.local': 'SUPABASE_URL=https://local-demo.invalid\nSUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiIsInByb2plY3QiOiJsb2NhbCJ9.ZGVtby1vbmx5\n',
  'supabase/config.toml': 'project_id = "local-demo"\napi_key = "env(SUPABASE_ANON_KEY)"\n',
  'supabase/.env.example': '# SERVICE_ROLE_KEY=your-service-role-key-here\nPUBLIC_API_URL=https://example.invalid\n',
  'supabase/src/demo-data.ts': 'export const DEMO_DATA_B64 = "eyJ1c2VyIjoic3ludGhldGljIiwibm90ZSI6ImV4YW1wbGUifQ==";\n',
  'supabase/seeds/dev-seed.sql': "-- local-only deterministic seed; not a deployed credential\nINSERT INTO users (email, password) VALUES ('demo@example.invalid', 'development-only-password');\n",
  'supabase/tests/scratch-auth.ts': 'const testPassword = "synthetic-test-password-not-valid";\nexport { testPassword };\n',
  'supabase/.env': 'PUBLIC_API_URL=https://local-demo.invalid\nEMPTY_SETTING=\n',
  'nextjs/src/client-api.ts': 'export const API_ORIGIN = process.env.NEXT_PUBLIC_API_ORIGIN || "http://localhost:3000";\n',
  'nextjs/src/client-fetch.ts': 'export async function loadUsers() { return fetch("/api/users"); }\n',
  'nextjs/src/recommendation.ts': 'export const guidance = "Use a test placeholder; production secrets come from the operator environment.";\n',
  'nextjs/package.json': JSON.stringify({ name: 'synthetic-next-feedback', version: '1.0.0', devDependencies: { 'left-pad': '1.3.0' } }, null, 2) + '\n',
  'nextjs/package-lock.json': JSON.stringify({ name: 'synthetic-next-feedback', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'synthetic-next-feedback', version: '1.0.0', devDependencies: { 'left-pad': '1.3.0' } }, 'node_modules/left-pad': { version: '1.3.0', dev: true } } }, null, 2) + '\n',
  'flask/config.py': "# DATABASE_URL=postgres://demo:placeholder@db.invalid/app\nSECRET_KEY = os.getenv('SECRET_KEY', 'dev-only-placeholder')\nDEBUG = True\n",
  'flask/tests/test_auth.py': "def test_login():\n    password = 'synthetic-test-password-not-valid'\n    assert password\n",
  'flask/.env.example': 'SECRET_KEY=replace-me\nDATABASE_URL=postgres://user:password@localhost/example\n',
  'flask/app/config.py': "import os\nSECRET_KEY = os.getenv('SECRET_KEY', 'dev-only-placeholder')\nDEBUG = os.getenv('FLASK_DEBUG', '1') == '1'\n",
  'flask/templates/profile.html': '<script>document.querySelector("#name").innerHTML = "{{ user_input }}";</script>\n',
  'flask/app/routes.py': "from flask import request, redirect, render_template_string\n\ndef next_page():\n    return redirect(request.args.get('next', '/'))\n\ndef greeting():\n    return render_template_string(f'<p>{request.args.get(\"name\")}</p>')\n",
  'flask/app/security.py': "WTF_CSRF_ENABLED = False\nTRUSTED_HOSTS = ['*']\n# Forwarded headers should only be trusted behind known proxies.\n",
  'flask/app/export.py': "def export_row(value):\n    return value\n# Spreadsheet cells must be escaped by the caller.\n",
  'flask/app/documents.py': "def build_document(user_text):\n    return '<p>' + user_text + '</p>'\n",
  'flask/requirements.txt': 'Flask==3.1.0\nrequests==2.32.3\n',
};

const controls = {
  'controls/secrets/positive.env': 'SERVICE_API_TOKEN=ghp_SYNTHETIC0000000000000000000000000000000000\n',
  'controls/secrets/negative.env': 'SERVICE_API_TOKEN=your-token-here\n',
  'controls/sast/positive.js': "function load(req, db) { return db.query('SELECT * FROM users WHERE id=' + req.query.id); }\n",
  'controls/sast/negative.js': 'function load(req, db) { return db.query("SELECT * FROM users WHERE id = ?", [req.query.id]); }\n',
  'controls/environment/positive.env': 'REQUIRED_API_ORIGIN=https://service.invalid\n',
  'controls/environment/negative.env.example': 'REQUIRED_API_ORIGIN=replace-me\n',
  'controls/dependencies/positive/requirements.txt': 'PyYAML==5.3.1\n',
  'controls/dependencies/negative/requirements.txt': 'PyYAML==6.0.2\n',
};

module.exports = { controls, files, records };
