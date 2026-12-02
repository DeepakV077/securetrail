'use strict';

// Independently authored synthetic secret and non-secret examples. Values are
// deliberately unissued test strings; no scanner output is used to create labels.
const positive = [
  ['aws-access-id', 'config/aws.ts', 'export const accessKeyId = "AKIAIOSYNTHETIC0001";', 'AWS IAM access-key identifier', 'The value uses the provider-specific access-key prefix and fixed identifier shape; it is paired with a credential-bearing field.'],
  ['github-pat', 'ci/release.yml', 'token: ghp_SYNTHETIC0000000000000000000000000000000000', 'GitHub personal access token', 'A provider-specific token is assigned to the CI authentication input and can authorize repository operations.'],
  ['gitlab-project-token', 'deploy/settings.json', '{ "project_token": "glpat-SYNTHETIC0000000000000000000000" }', 'GitLab project access token', 'The project token prefix and assignment context represent a repository-scoped credential disclosure.'],
  ['openai-key', 'services/ai.ts', 'const apiKey = "sk-proj-SYNTHETIC000000000000000000000000";', 'OpenAI API credential', 'The provider-specific project-key prefix is stored as a server credential in source.'],
  ['anthropic-key', 'services/model.ts', 'const apiKey = "sk-ant-api03-SYNTHETIC000000000000000000000";', 'Anthropic API credential', 'The provider-specific secret-key prefix appears in an API client configuration.'],
  ['stripe-live-secret', 'billing/config.ts', 'const stripeSecretKey = "sk_live_SYNTHETIC000000000000000000000000";', 'Stripe live secret key', 'A live-mode payment secret can authorize account operations and must not be embedded in code.'],
  ['slack-bot-token', 'ops/notify.js', 'const slackToken = "xoxb-SYNTHETIC-000000000000-000000000000-0000000000000000";', 'Slack bot token', 'A bot token in application source grants access according to the bot scopes.'],
  ['slack-webhook', 'ops/alerts.yml', 'webhook: "https://hooks.slack.com/services/T00000000/B00000000/SYNTHETIC0000000000000000"', 'Slack incoming webhook', 'Possession of the webhook path token permits posting to the configured workspace channel.'],
  ['supabase-service-role', 'backend/supabase.ts', 'const service_role = "eyJhbGciOiJIUzI1NiJ9.synthetic.service-role";', 'Supabase service-role credential', 'The assignment is explicitly server-privileged and bypasses row-level authorization; the JWT-like value is synthetic.'],
  ['database-postgres-uri', 'config/database.env', 'DATABASE_URL=postgres://app:SyntheticOnlyPass9@db.invalid:5432/app', 'PostgreSQL connection credential', 'The URI embeds a non-placeholder password that grants database access if used by the application.'],
  ['database-mysql-uri', 'config/mysql.json', '{ "url": "mysql://service:SyntheticOnlyPass8@db.invalid/app" }', 'MySQL connection credential', 'The connection URI contains a username and password rather than a runtime secret reference.'],
  ['database-mongodb-uri', 'config/mongo.ts', 'const uri = "mongodb://worker:SyntheticOnlyPass7@db.invalid:27017/store";', 'MongoDB connection credential', 'The URI embeds database authentication material in a source-controlled setting.'],
  ['database-redis-uri', 'config/cache.env', 'CACHE_URL=redis://cache-user:SyntheticOnlyPass6@cache.invalid:6379/0', 'Redis connection credential', 'The URL contains a password for a network-accessible cache service.'],
  ['jwt-inline', 'auth/test-fixture.json', '{ "session": "eyJhbGciOiJIUzI1NiJ9.c3ludGhldGljLWNsYWlt.c2lnbmF0dXJl" }', 'JWT-like static token', 'Three encoded token segments occur as a persisted session value; it is not generated at runtime.'],
  ['bearer-authorization', 'clients/internal.ts', 'const authorization = "Bearer syntheticBearerValue_0123456789abcdef";', 'Bearer token literal', 'An authorization header contains a fixed token rather than obtaining one from an authentication flow.'],
  ['private-key-marker', 'keys/fixture.pem', '-----BEGIN PRIVATE KEY----- synthetic fixture marker only', 'Private-key block marker', 'The private-key PEM marker indicates key material is expected at this location; content is intentionally non-operational.'],
  ['ssh-private-key-marker', 'keys/deploy.txt', '-----BEGIN OPENSSH PRIVATE KEY----- synthetic fixture marker only', 'OpenSSH private-key marker', 'The file declares a private-key block in a deploy credential path; no valid key body is included.'],
  ['password-assignment', 'legacy/auth.ts', 'const password = "SyntheticOnlyPassword-48";', 'Hardcoded password assignment', 'A password value is assigned directly in executable application source.'],
  ['generic-api-token', 'clients/payment.js', 'const paymentApiToken = "synthetic_api_token_7D9k2Q4p6R8t";', 'Generic API token assignment', 'The credential-named variable has a fixed high-entropy value and no environment indirection.'],
  ['generic-client-secret', 'config/oauth.yaml', 'client_secret: "SyntheticOAuthSecret-38b7-Only"', 'OAuth client secret', 'OAuth client authentication material is stored directly in a deployment configuration.'],
  ['sendgrid-api-key', 'mail/provider.ts', 'const mailKey = "SG.synthetic0123456789.synthetic0123456789";', 'Mail provider API key', 'The provider-shaped assignment is a credential input for outbound mail delivery.'],
  ['twilio-auth-token', 'sms/client.ts', 'authToken: "syntheticTwilioAuthToken0123456789",', 'SMS provider auth token', 'A fixed authentication token is colocated with the client configuration.'],
  ['npm-publish-token', 'release/.npmrc', '//registry.npmjs.org/:_authToken=syntheticNpmPublishToken0123456789', 'Package registry publish token', 'Registry authentication material in an npm config can enable package publication.'],
  ['azure-client-secret', 'cloud/azure.json', '{ "clientSecret": "SyntheticAzureClientSecret-3f9a" }', 'Cloud service principal secret', 'The service-principal secret is persisted in cloud deployment settings.'],
  ['gcp-service-account-secret', 'cloud/gcp.env', 'GOOGLE_PRIVATE_KEY=syntheticGcpPrivateKeyMaterial012345', 'Cloud signing-key assignment', 'A private-key environment assignment contains fixed material instead of a secret reference.'],
  ['jwt-template-literal', 'auth/template.js', 'const authorization = `Bearer syntheticTemplateToken0123456789`;', 'Bearer token in template literal', 'The template literal contains a fixed authorization credential and has no dynamic source.'],
  ['multiline-secret-assignment', 'config/multiline.env', 'SIGNING_SECRET="SyntheticOnlyMultilineSecret-Alpha-9f2c\ncontinued-value"', 'Signing secret assignment', 'A signing secret is stored in a genuinely multiline quoted configuration value.'],
  ['yaml-deployment-secret', 'deploy/app.yml', 'apiKey: "syntheticDeploymentApiKey0123456789"', 'Deployment API key', 'The deployment manifest persists a credential field rather than referencing an external secret store.'],
  ['dotenv-production-secret', 'config/.env.production', 'PAYMENT_SECRET=syntheticProductionPaymentSecret_9274', 'Production environment secret', 'A production environment file contains a concrete credential value rather than an unset template.'],
  ['test-fixture-secret', 'tests/fixtures/payment.ts', 'const sandboxPassword = "SyntheticOnlySandboxPass-5";', 'Credential in test fixture', 'Test code still becomes part of source archives and history; this value is explicitly synthetic but shaped as a credential.'],
  ['docker-build-arg-secret', 'containers/Dockerfile', 'ARG REGISTRY_PASSWORD=syntheticRegistryPassword_6f3a', 'Container build credential', 'A Docker build argument default can persist in image metadata and expose registry authentication material.'],
  ['ci-deploy-secret', 'ci/pipeline.yml', 'DEPLOY_TOKEN: "syntheticDeployToken_0172635489abcd"', 'CI deployment token', 'A pipeline job receives a fixed deployment credential instead of a protected CI secret reference.'],
  ['hex-signing-secret', 'crypto/key.ts', 'const signingSecret = "a8f1c9d2e4b6073a5c8e1f2d9b4a6073";', 'Hex-encoded signing secret', 'A high-entropy hexadecimal literal is assigned to a signing-secret field and may authenticate signatures.'],
  ['base64-secret', 'crypto/encoded.ts', 'const apiSecret = "c3ludGhldGljLW9ubHktc2VjcmV0LW1hdGVyaWFsLTAxMjM0NTY3ODk=";', 'Base64-encoded secret', 'The credential-named value decodes to a synthetic secret phrase and is stored as encoded source data.'],
  ['duplicate-occurrences', 'config/duplicates.ts', 'const first = "syntheticDuplicateSecret_0123456789";\nconst second = "syntheticDuplicateSecret_0123456789";', 'Duplicate secret occurrences', 'Two independent credential assignments on separate lines must remain distinct findings.'],
  ['computed-literal-concat', 'config/fragments.js', 'const token = "syntheticToken" + "Fragment0123456789";', 'Statically composed credential', 'Both fragments are compile-time literals and form a fixed credential, unlike runtime-only construction.'],
];

const negative = [
  ['placeholder-your-key', 'docs/setup.md', 'API_KEY=YOUR_API_KEY_HERE', 'Explicit placeholder value', 'The value is a conventional setup placeholder and cannot authenticate.'],
  ['placeholder-change-me', 'config/example.env', 'PASSWORD=change-me-before-deploy', 'Deployment placeholder', 'The value explicitly instructs operators to replace it and is not an issued credential.'],
  ['empty-secret-setting', 'config/empty.env', 'SERVICE_TOKEN=', 'Empty credential variable', 'No credential bytes are present, so this cannot be used for authentication.'],
  ['public-project-id', 'web/firebase.ts', 'const projectId = "sample-public-project-4821";', 'Public project identifier', 'The identifier locates a project but carries no authentication authority by itself.'],
  ['public-client-id', 'web/oauth.ts', 'const clientId = "public-client-12345.apps.example.invalid";', 'OAuth public client identifier', 'A public client ID is not a client secret and is intended to be visible in browser code.'],
  ['sha256-checksum', 'build/checksums.txt', 'artifact_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'Content checksum', 'A digest used to verify artifact integrity is not a credential and has no authentication context.'],
  ['git-object-hash', 'docs/revisions.md', 'commit=0123456789abcdef0123456789abcdef01234567', 'Git object identifier', 'The hexadecimal value identifies a revision and does not grant repository access.'],
  ['base64-documentation', 'docs/encoding.md', 'const sample = "aGVsbG8gd29ybGQ=";', 'Encoded non-secret text', 'The encoded value decodes to ordinary prose and is not assigned to a credential field.'],
  ['hash-password-example', 'docs/hashing.md', 'const digest = "5f4dcc3b5aa765d61d8327deb882cf99";', 'Example digest', 'This is a documented digest example and is not a plaintext password or authentication token.'],
  ['redacted-log-entry', 'docs/incident-example.txt', 'authorization: Bearer [REDACTED]', 'Redacted credential example', 'The credential is explicitly removed; the marker is not usable secret material.'],
  ['environment-reference-only', 'src/client.ts', 'const token = process.env.API_TOKEN;', 'Runtime environment reference', 'The code references a runtime secret without embedding its value.'],
  ['safe-secret-manager-call', 'src/secret-store.ts', 'const password = await vault.read("payments/db/password");', 'Secret manager lookup', 'Only a secret reference is stored in source and the secret value is acquired at runtime.'],
  ['test-random-secret', 'tests/auth.test.ts', 'const token = crypto.randomBytes(32).toString("hex");', 'Runtime-generated test token', 'The test token is generated during execution and no static credential exists in the fixture.'],
  ['public-key-only', 'config/ssh.pub', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISyntheticPublicOnlyKey fixture', 'SSH public key', 'Public keys are designed for distribution and do not provide the private signing capability.'],
  ['example-domain-uri', 'docs/database.md', 'DATABASE_URL=postgres://user:password@localhost:5432/example', 'Documentation connection example', 'The URI uses documentation-only local values and is not a live service credential.'],
  ['common-lorem-assignment', 'src/messages.ts', 'const secret = "This is ordinary explanatory text for the interface.";', 'Low-entropy prose assignment', 'The value is ordinary human-readable copy and lacks credential structure or entropy.'],
  ['long-random-build-id', 'build/manifest.json', '{ "buildId": "d2ac47e619a08b3f5c71e9204a6d8f10" }', 'Build identifier', 'The hexadecimal value is generated build metadata and is not used for authentication.'],
  ['fake-jwt-documentation', 'docs/jwt.md', 'const tokenShape = "header.payload.signature";', 'JWT shape documentation', 'The text explains token segments but contains no encoded claims or signature.'],
  ['masked-config-value', 'ops/values.yaml', 'api_token: "********"', 'Masked secret value', 'The configured value is a masking glyph sequence rather than a reusable credential.'],
  ['version-string', 'src/version.ts', 'export const version = "1.23.456789";', 'Version number', 'A dotted numeric version may resemble token structure but identifies a release only.'],
  ['public-map-key-allowlist', 'web/maps.ts', 'const mapKey = import.meta.env.VITE_PUBLIC_MAP_KEY;', 'Public browser API key reference', 'The application intentionally reads a public, restricted browser key from build-time configuration.'],
  ['multiline-doc-placeholder', 'docs/configuration.md', 'PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\n<replace with generated key>\\n-----END PRIVATE KEY-----"', 'Private-key documentation placeholder', 'The example body is an explicit replacement instruction and does not contain key material.'],
  ['runtime-fragment-construction', 'src/token-builder.ts', 'const token = process.env.TOKEN_PREFIX + getRuntimeSuffix();', 'Dynamic runtime construction', 'The final secret value depends on runtime state and is not statically present; this capability is explicitly unsupported.'],
  ['encrypted-secret-blob', 'config/encrypted.json', '{ "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEA==", "algorithm": "AES-GCM" }', 'Encrypted configuration ciphertext', 'The value is ciphertext without a decryption key and is not itself a credential.'],
];

function build() {
  const cases = [];
  const entries = [
    ...positive.map(row => ({ row, positive: true })),
    ...negative.map(row => ({ row, positive: false })),
  ];
  for (let index = 0; index < entries.length; index++) {
    const { row, positive: hasFinding } = entries[index];
    const [id, file, content, vulnerability, explanation] = row;
    const unsupported = id === 'runtime-fragment-construction';
    const fixture = { path: file, content: `${content}\n` };
    if (id === 'test-fixture-secret') fixture.vcsStatus = 'tracked';
    if (id === 'dotenv-production-secret') fixture.vcsStatus = 'ignored';
    const fixtures = [fixture];
    if (fixture.vcsStatus === 'ignored') fixtures.push({ path: '.gitignore', content: `/${file}\n` });
    cases.push({
      id: `sec-${id}`,
      split: index % 5 === 0 ? 'held-out' : 'development',
      scanner: 'secrets',
      language: file.endsWith('.env') || file.endsWith('.yml') || file.endsWith('.yaml') || file.endsWith('.json') || file.endsWith('.pem') || file.endsWith('.txt') || file.endsWith('.npmrc') || file.endsWith('.pub') ? 'configuration' : file.endsWith('.md') ? 'markdown' : 'javascript',
      framework: null,
      vulnerability,
      evaluationCategory: 'credential-exposure',
      expectedFindings: hasFinding ? (id === 'duplicate-occurrences'
        ? [1, 2].map(line => ({ category: 'credential-exposure', file, line }))
        : [{ category: 'credential-exposure', file, line: 1 }]) : [],
      expectedAbsenceOfFindings: hasFinding ? null : `No credential finding is expected: ${explanation}`,
      severityRationale: `${hasFinding ? 'High' : 'Info'} severity rationale: ${explanation} The label evaluates credential exposure rather than whether the synthetic string was ever issued.`,
      groundTruthExplanation: explanation,
      capability: unsupported ? 'unsupported' : 'supported',
      ...(unsupported ? { unsupportedReason: 'The complete credential is assembled from runtime input and is not statically present in this fixture.' } : {}),
      fixtures,
    });
  }
  if (positive.length !== 36 || negative.length !== 24) throw new Error('Secret corpus source composition changed');
  return cases;
}

module.exports = { build };
