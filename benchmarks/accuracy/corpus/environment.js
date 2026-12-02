'use strict';

const rows = [
  // Secret-file exposure and template strategy.
  ['env-file-unignored', 'supported', 'secrets-file-not-ignored', 'node', [{ path: '.env', content: 'APP_MODE=production\n' }], '.env', 1, 'A real environment file exists without a repository ignore rule, so it can be accidentally committed.'],
  ['env-file-ignored', 'negative', 'secrets-file-ignored', 'node', [{ path: '.env', content: 'APP_MODE=production\n' }, { path: '.gitignore', content: '.env\n' }], null, 0, 'The sensitive environment file is explicitly excluded from Git by the local ignore policy.'],
  ['env-file-hardcoded-password', 'supported', 'hardcoded-env-credential', 'node', [{ path: '.env', content: 'DB_PASSWORD=SyntheticOnlyDatabasePass-99\n' }, { path: '.gitignore', content: '.env\n' }], '.env', 1, 'The environment file contains a concrete non-placeholder password value.'],
  ['env-file-placeholder', 'negative', 'placeholder-environment-template', 'node', [{ path: '.env.example', content: 'DB_PASSWORD=replace-me\n' }, { path: '.gitignore', content: '.env*\n!.env.example\n' }], null, 0, 'The example file documents a replacement placeholder and has no active credential value.'],
  ['production-env-nested-public', 'supported', 'unexpected-production-env-location', 'vite', [{ path: 'public/.env.production', content: 'API_ORIGIN=https://api.example.invalid\n' }], 'public/.env.production', 1, 'Production environment configuration sits in a public asset directory that may be served to clients.'],

  // Framework-specific client exposure and safe public configuration.
  ['vite-public-private-key', 'supported', 'vite-public-sensitive-variable', 'vite', [{ path: '.env', content: 'VITE_DATABASE_PASSWORD=SyntheticOnlyDbPass-47\n' }, { path: 'src/client.js', content: 'const password = import.meta.env.VITE_DATABASE_PASSWORD;\n' }], '.env', 1, 'A VITE_ prefixed password is compiled into the client bundle and exposes a server credential.'],
  ['next-public-payment-secret', 'supported', 'next-public-sensitive-variable', 'nextjs', [{ path: '.env', content: 'NEXT_PUBLIC_STRIPE_SECRET=SyntheticOnlyStripe-47\n' }, { path: 'src/client.js', content: 'const key = process.env.NEXT_PUBLIC_STRIPE_SECRET;\n' }], '.env', 1, 'A secret-like Next.js public variable is explicitly exposed to browser bundles.'],
  ['react-public-signing-key', 'supported', 'react-public-sensitive-variable', 'react', [{ path: '.env', content: 'REACT_APP_JWT_SECRET=SyntheticOnlyJwtSecret-48\n' }, { path: 'src/client.js', content: 'const key = process.env.REACT_APP_JWT_SECRET;\n' }], '.env', 1, 'A signing secret uses the Create React App public prefix and is referenced by client code.'],
  ['nuxt-public-service-token', 'supported', 'nuxt-public-sensitive-variable', 'nuxt', [{ path: '.env', content: 'NUXT_PUBLIC_SERVICE_TOKEN=SyntheticOnlyNuxtToken-48\n' }, { path: 'app.js', content: 'const token = useRuntimeConfig().public.serviceToken;\n' }], '.env', 1, 'A server service token is declared under Nuxt public runtime configuration.'],
  ['astro-public-api-secret', 'supported', 'astro-public-sensitive-variable', 'astro', [{ path: '.env', content: 'PUBLIC_PAYMENT_API_SECRET=SyntheticOnlyAstroSecret-48\n' }, { path: 'src/page.astro', content: 'const secret = import.meta.env.PUBLIC_PAYMENT_API_SECRET;\n' }], '.env', 1, 'An API secret is configured with Astro’s client-visible PUBLIC_ prefix.'],
  ['safe-vite-public-origin', 'negative', 'safe-public-configuration', 'vite', [{ path: '.env', content: 'VITE_PUBLIC_API_ORIGIN=https://api.example.invalid\n' }, { path: 'src/client.js', content: 'const origin = import.meta.env.VITE_PUBLIC_API_ORIGIN;\n' }], null, 0, 'The Vite variable contains a deliberately public service origin rather than authentication material.'],

  // Insecure deployment values and secure counterparts.
  ['tls-verification-off', 'supported', 'tls-verification-disabled', 'node', [{ path: '.env.production', content: 'NODE_TLS_REJECT_UNAUTHORIZED=0\n' }], '.env.production', 1, 'Disabling Node TLS certificate verification removes peer authentication in production.'],
  ['debug-production', 'supported', 'debug-enabled-production', 'node', [{ path: '.env.production', content: 'NODE_ENV=production\nDEBUG=true\n' }], '.env.production', 2, 'Debug mode is enabled in the production environment and can expose diagnostics or data.'],
  ['wildcard-cors', 'supported', 'wildcard-cors-origin', 'node', [{ path: '.env', content: 'CORS_ORIGIN=*\n' }], '.env', 1, 'A wildcard origin grants browser access to every site and defeats an origin allowlist.'],
  ['weak-cookie-default', 'supported', 'insecure-cookie-session-setting', 'node', [{ path: '.env', content: 'SESSION_COOKIE_SECURE=false\nSESSION_COOKIE_HTTPONLY=false\n' }], '.env', 1, 'Both transport and script-access protections are disabled for a session cookie.'],
  ['auth-disabled', 'supported', 'security-feature-disabled', 'node', [{ path: '.env', content: 'AUTH_REQUIRED=false\n' }], '.env', 1, 'Authentication is explicitly disabled in a shared application configuration.'],
  ['allow-all-ip-range', 'supported', 'permissive-security-wildcard', 'node', [{ path: '.env', content: 'ADMIN_ALLOWED_IPS=*\n' }], '.env', 1, 'A privileged administrative access control uses an allow-all value.'],
  ['secure-production-values', 'negative', 'secure-production-settings', 'node', [{ path: '.env.production', content: 'NODE_ENV=production\nDEBUG=false\nCORS_ORIGIN=https://app.example.invalid\nSESSION_COOKIE_SECURE=true\nSESSION_COOKIE_HTTPONLY=true\n' }], null, 0, 'Production mode uses debug-off, a fixed origin, and protected session-cookie settings.'],

  // Missing and unused configuration contract cases.
  ['referenced-key-missing-example', 'supported', 'missing-from-example', 'node', [{ path: '.env.example', content: 'PORT=\n' }, { path: 'src/db.js', content: 'const url = process.env.DATABASE_URL;\n' }], 'src/db.js', 1, 'Source requires DATABASE_URL but the operator-facing environment template does not document it.'],
  ['unused-example-key', 'supported', 'unused-example-variable', 'node', [{ path: '.env.example', content: 'OBSOLETE_MODE=\n' }, { path: 'src/app.js', content: 'export const ready = true;\n' }], '.env.example', 1, 'The example declares a variable that no source file or runtime configuration consumes.'],
  ['duplicate-env-declarations', 'supported', 'inconsistent-env-definitions', 'node', [{ path: '.env', content: 'PORT=3000\nPORT=4000\n' }, { path: '.env.example', content: 'PORT=\n' }], '.env', 2, 'The same environment key has two conflicting active values in one environment file.'],
  ['required-value-empty', 'supported', 'required-env-empty', 'node', [{ path: '.env', content: 'DATABASE_URL=\n' }, { path: '.env.example', content: 'DATABASE_URL=\n' }, { path: 'src/db.js', content: 'const url = process.env.DATABASE_URL;\n' }], '.env', 1, 'A referenced required database variable is present but empty in the active environment file.'],
  ['hardcoded-secret-fallback', 'supported', 'sensitive-env-fallback', 'node', [{ path: 'src/auth.js', content: 'const key = process.env.SIGNING_KEY || "SyntheticOnlyFallbackKey-555";\n' }], 'src/auth.js', 1, 'Missing signing configuration silently falls back to a fixed key embedded in source.'],
  ['production-localhost-url', 'supported', 'production-development-url', 'node', [{ path: '.env.production', content: 'PUBLIC_API_URL=http://localhost:8080\n' }], '.env.production', 1, 'Production configuration points at a plaintext localhost endpoint rather than a deployed service.'],
  ['client-server-env-misuse', 'supported', 'server-variable-client-access', 'nextjs', [{ path: 'src/components/page.js', content: 'const secret = process.env.DATABASE_PASSWORD;\n' }], 'src/components/page.js', 1, 'Client component code references a server-only credential that must not cross the browser boundary.'],
  ['all-required-values-documented', 'negative', 'complete-env-contract', 'node', [{ path: '.env.example', content: 'DATABASE_URL=\nPORT=\n' }, { path: 'src/db.js', content: 'const url=process.env.DATABASE_URL; const port=process.env.PORT;\n' }], null, 0, 'Every referenced configuration key is documented and represented by a non-secret placeholder.'],

  // Monorepo scopes, overrides, computed access, and uncertainty.
  ['workspace-backend-key-missing', 'supported', 'workspace-env-drift', 'node', [{ path: 'packages/api/.env.example', content: 'PORT=\n' }, { path: 'packages/api/src/server.js', content: 'const db=process.env.DATABASE_URL;\n' }, { path: 'packages/web/.env.example', content: 'PUBLIC_URL=\n' }], 'packages/api/src/server.js', 1, 'The backend workspace consumes a database key absent from its own scoped example file.'],
  ['workspace-shared-template', 'negative', 'workspace-shared-env-contract', 'node', [{ path: '.env.example', content: 'DATABASE_URL=\n' }, { path: 'packages/api/src/server.js', content: 'const db=process.env.DATABASE_URL;\n' }], null, 0, 'A root-level shared template documents the key used by the package in this fixture.'],
  ['workspace-production-override', 'supported', 'conflicting-env-overrides', 'node', [{ path: '.env', content: 'API_ORIGIN=https://api.example.invalid\n' }, { path: 'packages/api/.env.production', content: 'API_ORIGIN=http://localhost:8080\n' }, { path: 'packages/api/src/config.js', content: 'const origin=process.env.API_ORIGIN;\n' }], 'packages/api/.env.production', 1, 'A nested production override replaces the safe shared origin with a development-only plaintext endpoint.'],
  ['computed-env-known-key', 'negative', 'computed-environment-lookup', 'node', [{ path: '.env.example', content: 'PAYMENT_TOKEN=\n' }, { path: 'src/payment.js', content: 'const key = `PAYMENT_${"TOKEN"}`; const token = process.env[key];\n' }], null, 0, 'The computed environment key resolves to a documented non-secret placeholder and has no insecure fallback.'],
  ['dynamic-env-unresolved', 'unsupported', 'dynamic-environment-access', 'node', [{ path: 'src/config.js', content: 'const key = chooseConfigNameFromRemotePolicy(); const value = process.env[key];\n' }], null, 0, 'The variable name depends on a runtime policy response and cannot be statically enumerated from local source.'],
  ['public-prefix-safe-analytics', 'negative', 'public-analytics-identifier', 'vite', [{ path: '.env', content: 'VITE_ANALYTICS_PROJECT_ID=public-project-4821\n' }, { path: 'src/analytics.js', content: 'const id=import.meta.env.VITE_ANALYTICS_PROJECT_ID;\n' }], null, 0, 'The exposed value is a public analytics project identifier with no authentication authority.'],
  ['dotenv-development-template', 'negative', 'development-template-only', 'node', [{ path: '.env.example', content: 'NODE_ENV=development\nDEBUG=false\n' }, { path: 'src/app.js', content: 'export const mode = process.env.NODE_ENV;\n' }], null, 0, 'Development defaults exist only in a clearly named template and do not affect production configuration.'],
  ['multiple-env-overrides-aligned', 'negative', 'aligned-environment-overrides', 'node', [{ path: '.env', content: 'LOG_LEVEL=info\n' }, { path: '.env.production', content: 'LOG_LEVEL=warn\n' }, { path: 'src/log.js', content: 'const level=process.env.LOG_LEVEL;\n' }], null, 0, 'Environment-specific log levels intentionally differ while preserving safe production behavior.'],
  ['unused-active-variable', 'supported', 'unused-environment-variable', 'node', [{ path: '.env', content: 'LEGACY_SWITCH=true\n' }, { path: 'src/app.js', content: 'export const ready = true;\n' }], '.env', 1, 'An active environment value has no corresponding source or declared runtime consumer.'],
  ['required-reference-absent', 'supported', 'missing-required-environment-variable', 'node', [{ path: '.env.example', content: 'PORT=\n' }, { path: 'src/auth.js', content: 'const secret = process.env.SESSION_SECRET;\n' }], 'src/auth.js', 1, 'Authentication references SESSION_SECRET but no active value or template declaration supplies it.'],
  ['template-key-not-in-active-env', 'supported', 'environment-definition-drift', 'node', [{ path: '.env.example', content: 'PAYMENT_REGION=\n' }, { path: '.env', content: 'PORT=3000\n' }, { path: 'src/payment.js', content: 'const region=process.env.PAYMENT_REGION;\n' }], '.env.example', 1, 'The documented payment setting is not present in the active environment file used by this fixture.'],
  ['next-server-only-variable', 'negative', 'next-server-private-config', 'nextjs', [{ path: '.env', content: 'DATABASE_PASSWORD=SyntheticOnlyServerPassword-22\n' }, { path: 'app/api/data/route.js', content: 'export async function GET(){ return query(process.env.DATABASE_PASSWORD); }\n' }], null, 0, 'The database credential is read only by a server route and uses no client-visible prefix.'],
  ['framework-wrapper-private-env', 'negative', 'private-framework-config', 'nuxt', [{ path: '.env', content: 'DATABASE_PASSWORD=SyntheticOnlyPrivatePass-21\n' }, { path: 'nuxt.config.js', content: 'export default defineNuxtConfig({runtimeConfig:{databasePassword:process.env.DATABASE_PASSWORD}});\n' }], null, 0, 'The value is bound to private runtime configuration and is not placed in the public client namespace.'],
  ['vite-public-server-secret-alias', 'supported', 'vite-public-sensitive-variable', 'vite', [{ path: '.env', content: 'VITE_PRIVATE_SIGNING_KEY=SyntheticOnlySigningKey-71\n' }, { path: 'vite.config.js', content: 'export default {define:{"process.env.SIGNING_KEY":process.env.VITE_PRIVATE_SIGNING_KEY}};\n' }], '.env', 1, 'A private signing key is assigned a Vite public prefix and injected through a build configuration wrapper.'],
];

const environmentRuleByLabel = {
  'secrets-file-not-ignored': 'env-001',
  'hardcoded-env-credential': 'env-004',
  'unexpected-production-env-location': 'env-003',
  'vite-public-sensitive-variable': 'env-007',
  'next-public-sensitive-variable': 'env-008',
  'react-public-sensitive-variable': 'env-009',
  'nuxt-public-sensitive-variable': 'env-010',
  'astro-public-sensitive-variable': 'env-011',
  'tls-verification-disabled': 'env-013',
  'debug-enabled-production': 'env-014',
  'wildcard-cors-origin': 'env-015',
  'insecure-cookie-session-setting': 'env-016',
  'security-feature-disabled': 'env-017',
  'permissive-security-wildcard': 'env-018',
  'missing-from-example': 'env-019',
  'workspace-env-drift': 'env-019',
  'unused-example-variable': 'env-020',
  'unused-environment-variable': 'env-020',
  'inconsistent-env-definitions': 'env-021',
  'conflicting-env-overrides': 'env-024',
  'required-env-empty': 'env-022',
  'missing-required-environment-variable': 'env-022',
  'sensitive-env-fallback': 'env-023',
  'production-development-url': 'env-024',
  'server-variable-client-access': 'env-025',
  'environment-definition-drift': 'env-019',
  'secrets-file-ignored': 'env-001',
  'placeholder-environment-template': 'env-004',
  'safe-public-configuration': 'env-007',
  'secure-production-settings': 'env-013',
  'complete-env-contract': 'env-022',
  'workspace-shared-env-contract': 'env-019',
  'computed-environment-lookup': 'env-022',
  'dynamic-environment-access': 'env-025',
  'public-analytics-identifier': 'env-007',
  'development-template-only': 'env-014',
  'aligned-environment-overrides': 'env-024',
  'next-server-private-config': 'env-008',
  'private-framework-config': 'env-010',
};

function build() {
  if (rows.length !== 40) throw new Error('Environment corpus source composition changed');
  return rows.map((row, index) => {
    const [id, disposition, vulnerability, framework, fixtures, findingFile, line, explanation] = row;
    const unsupported = disposition === 'unsupported';
    const positive = disposition === 'supported';
    const category = environmentRuleByLabel[vulnerability];
    if (!category) throw new Error(`Missing independent ENV evaluation category for ${vulnerability}`);
    return {
      id: `env-${id}`,
      split: index % 5 === 0 ? 'held-out' : 'development',
      scanner: 'environment',
      language: 'javascript',
      framework,
      vulnerability,
      evaluationCategory: category,
      expectedFindings: positive ? [{ category, file: findingFile, line }] : [],
      expectedAbsenceOfFindings: positive ? null : `No environment-security finding is expected: ${explanation}`,
      severityRationale: `${positive ? 'High' : 'Info'} severity: ${explanation} The label is scoped to configuration exposure, availability, or integrity in this fixture.`,
      groundTruthExplanation: explanation,
      capability: unsupported ? 'unsupported' : 'supported',
      ...(unsupported ? { unsupportedReason: 'The variable name depends on a runtime value that cannot be statically enumerated in the supported analysis.' } : {}),
      fixtures,
    };
  });
}

module.exports = { build };
