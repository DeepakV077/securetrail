'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

// Deterministic, locally invented, never-issued token-shaped values. Labels
// predate and are independent of every scanner result. This supplement does
// not amend manifest/v1.json.
const cases = [
  ['github-pat-high-entropy', 'development', true, 'github personal access token', 'config/release.yml', 'token: ghp_a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB3eZ\n', 'The value follows the documented provider prefix and token alphabet, has non-repetitive material, and is assigned as an authentication input. It is a never-issued synthetic string.'],
  ['gitlab-pat-high-entropy', 'development', true, 'GitLab project token', 'deploy/settings.json', '{ "project_token": "glpat-a8K3mQ7vP2xL9nR4tY6cD1sF5hJ" }\n', 'The value uses the provider token prefix and a non-repetitive synthetic suffix in a credential field; it was never issued.'],
  ['stripe-secret-high-entropy', 'development', true, 'Stripe live secret key', 'billing/provider.ts', 'const stripeSecret = "sk_live_a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB";\n', 'The provider-shaped live-mode secret is statically assigned as an authentication input; the value is random-looking synthetic material and was never issued.'],
  ['slack-bot-token-high-entropy', 'development', true, 'Slack bot token', 'ops/notify.ts', 'const botToken = "xoxb-482901-730156-a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB";\n', 'The token uses the bot-token structure with non-repetitive suffix material in an authentication field; it cannot authenticate to a real workspace.'],
  ['slack-webhook-high-entropy', 'development', true, 'Slack incoming webhook', 'ops/alerts.yml', 'webhook: "https://hooks.slack.com/services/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5hJ0wB"\n', 'A provider-shaped webhook credential appears in deployment configuration; the token is locally invented and never issued.'],
  ['aws-secret-key-high-entropy', 'development', true, 'AWS secret access key', 'cloud/credentials.env', 'AWS_ACCESS_KEY_ID=AKIA4K3M2N7P8Q1R5T6U\nAWS_SECRET_ACCESS_KEY=a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB7eZ2qR5tY8uI1oP4\n', 'A credential-shaped access-key pair is assigned to AWS authentication fields; both values are invented and were never issued.'],
  ['sendgrid-key-high-entropy', 'development', true, 'SendGrid API key', 'mail/provider.yml', 'api_key: "SG.a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB.a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB7eZ2qR5tY8uI1oP4"\n', 'The value uses a provider-specific API-key form with non-repetitive synthetic segments; it was never issued.'],
  ['database-uri-high-entropy', 'development', true, 'PostgreSQL connection credential', 'config/database.env', 'DATABASE_URL=postgres://service:a8K3mQ7vP2xL9nR4tY6cD1sF5hJ0wB@db.invalid:5432/app\n', 'A static database URI embeds non-repetitive password material in an authentication-bearing field; the host is reserved and the value is synthetic.'],
  ['public-anon-identifier', 'development', false, 'Public local-development identifier', 'config/public.env', 'SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.invalid-signature\n', 'The value is explicitly a public anonymous identifier and the signature is invalid; no privileged service-role credential is present.'],
  ['runtime-env-reference', 'development', false, 'Environment variable reference', 'config/service.toml', 'api_key = "env(SERVICE_API_KEY)"\n', 'This is a runtime lookup expression, not a concrete value, and cannot authenticate without operator-provided environment state.'],
  ['commented-placeholder', 'development', false, 'Commented example placeholder', 'config/sample.env', '# SERVICE_TOKEN=replace-with-a-token\n', 'The assignment is commented and the value is an explicit placeholder, so it is not an active credential.'],
  ['placeholder-value', 'development', false, 'Unconfigured placeholder', 'config/example.yml', 'api_key: "your-api-key-here"\n', 'The value is an obvious replacement instruction and has no credential entropy or authentic provider material.'],
  ['base64-public-data', 'development', false, 'Encoded non-sensitive application data', 'config/client.ts', 'export const DEFAULTS_B64 = "eyJwYWdlIjoiaG9tZSIsIm1vZGUiOiJkZW1vIn0=";\n', 'The encoded object contains only public UI defaults and has no credential semantics.'],
  ['checksum-only', 'development', false, 'SHA-256 checksum', 'artifacts/checksums.txt', 'sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n', 'A checksum is integrity metadata, not an authentication secret.'],
  ['documentation-token-example', 'held-out', false, 'Documentation placeholder', 'docs/configuration.md', 'Example only: set SERVICE_API_KEY to <your-api-key>; never paste a live token here.\n', 'The documentation explicitly uses a non-value placeholder and warns against real credentials.'],
  ['low-entropy-test-password', 'held-out', false, 'Test-only low-entropy password', 'tests/auth.spec.ts', 'const password = "password123";\n', 'This is a low-entropy test-only value with no provider-specific token format; it must not receive production-secret severity or rotation advice.'],
];

const scenarios = cases.map(([id, split, positive, vuln, file, content, explanation]) => ({
  id: `secret-format-${id}`,
  split,
  scanner: 'secrets',
  language: 'configuration',
  framework: null,
  vulnerability: vuln,
  evaluationCategory: 'credential-exposure',
  expectedFindings: positive ? [{ category: 'credential-exposure', file, line: id === 'aws-secret-key-high-entropy' ? 2 : 1 }] : [],
  expectedAbsenceOfFindings: positive ? null : 'No concrete credential is present; labels reflect token semantics and context rather than a scanner match.',
  severityRationale: `Ground-truth ${positive ? 'positive' : 'negative'} label is based on credential semantics, field context, and a never-issued synthetic value; it is not derived from scanner output.`,
  groundTruthExplanation: explanation,
  capability: 'supported',
  fixtures: [{ path: file, content }],
}));

const manifest = { manifestVersion: 1, corpusVersion: '1.1.0', scenarios };
const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'manifest-v1.schema.json'), 'utf8'));
const { validateManifest } = require('../evaluator');
validateManifest(manifest, schema);
const bytes = Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
const target = path.join(__dirname, '..', 'manifest', 'secrets-format-supplement-v1.1.json');
function writeDeterministic(targetPath, content) {
  try {
    fs.writeFileSync(targetPath, content, { flag: 'wx', mode: 0o600 });
  } catch (error) {
    if (error.code !== 'EEXIST' || !fs.readFileSync(targetPath).equals(content)) throw error;
  }
}
writeDeterministic(target, bytes);
const lock = {
  corpusVersion: manifest.corpusVersion,
  manifestSha256: createHash('sha256').update(bytes).digest('hex'),
  scenarioCount: scenarios.length,
  positiveCases: scenarios.filter(scenario => scenario.expectedFindings.length > 0).length,
  negativeCases: scenarios.filter(scenario => scenario.expectedFindings.length === 0).length,
  status: 'separately-versioned-calibration-supplement',
  groundTruthPolicy: 'Authored from token semantics and context before scanner execution; never revise to match tool output.',
};
writeDeterministic(path.join(__dirname, '..', 'manifest', 'secrets-format-supplement-v1.1.lock.json'), Buffer.from(`${JSON.stringify(lock, null, 2)}\n`, 'utf8'));
process.stdout.write(JSON.stringify(lock, null, 2) + '\n');
