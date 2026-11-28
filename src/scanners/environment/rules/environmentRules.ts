// src/scanners/environment/rules/environmentRules.ts
// Stable, documented rule definitions ENV-001 through ENV-025.

import { RuleMetadata } from '../../../core/rules/ruleMetadata';
import { EnvironmentRuleDefinition } from '../types';

export const ENVIRONMENT_RULES: readonly EnvironmentRuleDefinition[] = [
  // A. Environment file security
  {
    id: 'ENV-001',
    name: 'EnvFileNotGitignored',
    description: 'An environment file is not covered by .gitignore and risks being committed.',
    defaultSeverity: 'high',
    remediation: 'Add ".env*" (excluding ".env.example" / ".env.template") to .gitignore.',
    tags: ['environment', 'gitignore'],
  },
  {
    id: 'ENV-002',
    name: 'EnvFileTrackedByGit',
    description: 'A sensitive environment file is actively tracked in Git.',
    defaultSeverity: 'critical',
    remediation: 'Run "git rm --cached <file>", add it to .gitignore, and rotate any exposed credentials.',
    tags: ['environment', 'git', 'exposure'],
  },
  {
    id: 'ENV-003',
    name: 'UnexpectedProductionEnvFile',
    description: 'A production environment file exists in an unexpected subdirectory or client-accessible path.',
    defaultSeverity: 'medium',
    remediation: 'Ensure production environment files are not stored inside public/static or nested source directories.',
    tags: ['environment', 'production'],
  },
  {
    id: 'ENV-004',
    name: 'EnvFileHardcodedCredentials',
    description: 'An environment file contains values matching known secret or credential patterns.',
    defaultSeverity: 'high',
    remediation: 'Ensure this file is never committed to VCS and inject production secrets via a secret manager.',
    tags: ['environment', 'secret'],
  },
  {
    id: 'ENV-005',
    name: 'PermissiveEnvFilePermissions',
    description: 'An environment file has overly permissive filesystem permissions (group/world readable).',
    defaultSeverity: 'medium',
    remediation: 'Restrict file permissions (e.g., chmod 600 .env) so other local users cannot read it.',
    tags: ['environment', 'permissions'],
  },
  {
    id: 'ENV-006',
    name: 'MissingEnvTemplateStrategy',
    description: 'Environment files are present without a corresponding .env.example/.env.template file.',
    defaultSeverity: 'info',
    remediation: 'Create a .env.example file with placeholder keys (no real secrets) to document required configuration.',
    tags: ['environment', 'documentation'],
  },

  // B. Public variable exposure
  {
    id: 'ENV-007',
    name: 'VitePublicSensitiveVar',
    description: 'A Vite VITE_ prefixed variable name suggests a sensitive credential that will be bundled into client code.',
    defaultSeverity: 'high',
    remediation: 'Remove the VITE_ prefix and access the secret strictly on the server.',
    tags: ['environment', 'vite', 'exposure'],
  },
  {
    id: 'ENV-008',
    name: 'NextjsPublicSensitiveVar',
    description: 'A Next.js NEXT_PUBLIC_ prefixed variable name suggests a sensitive credential exposed to the browser.',
    defaultSeverity: 'high',
    remediation: 'Remove the NEXT_PUBLIC_ prefix and move access to Server Components, API routes, or server actions.',
    tags: ['environment', 'nextjs', 'exposure'],
  },
  {
    id: 'ENV-009',
    name: 'ReactPublicSensitiveVar',
    description: 'A Create React App REACT_APP_ prefixed variable name suggests a sensitive credential exposed to the browser.',
    defaultSeverity: 'high',
    remediation: 'Remove the secret from REACT_APP_* and proxy sensitive calls through a backend API.',
    tags: ['environment', 'react', 'exposure'],
  },
  {
    id: 'ENV-010',
    name: 'NuxtPublicSensitiveVar',
    description: 'A Nuxt NUXT_PUBLIC_ prefixed variable name suggests a sensitive credential exposed to client runtimeConfig.',
    defaultSeverity: 'high',
    remediation: 'Move the variable to private runtimeConfig (without NUXT_PUBLIC_ prefix).',
    tags: ['environment', 'nuxt', 'exposure'],
  },
  {
    id: 'ENV-011',
    name: 'AstroPublicSensitiveVar',
    description: 'An Astro PUBLIC_ prefixed variable name suggests a sensitive credential exposed to client bundles.',
    defaultSeverity: 'high',
    remediation: 'Remove the PUBLIC_ prefix and use the variable only in server-side Astro endpoints/SSR.',
    tags: ['environment', 'astro', 'exposure'],
  },
  {
    id: 'ENV-012',
    name: 'FrameworkPublicSensitiveVar',
    description: 'A framework public-prefixed variable name suggests a sensitive credential exposed to client code.',
    defaultSeverity: 'high',
    remediation: 'Remove the public prefix and keep sensitive credentials server-side.',
    tags: ['environment', 'framework', 'exposure'],
  },

  // C. Unsafe configuration
  {
    id: 'ENV-013',
    name: 'InsecureTLSConfiguration',
    description: 'TLS certificate verification is disabled via environment configuration (e.g., NODE_TLS_REJECT_UNAUTHORIZED=0).',
    defaultSeverity: 'critical',
    remediation: 'Remove TLS verification bypasses and configure valid CA certificates instead.',
    tags: ['environment', 'tls', 'crypto'],
  },
  {
    id: 'ENV-014',
    name: 'DebugEnabledInProduction',
    description: 'Debug mode or development mode is enabled inside a production environment configuration.',
    defaultSeverity: 'high',
    remediation: 'Set DEBUG=false and NODE_ENV=production in production environment files.',
    tags: ['environment', 'production', 'debug'],
  },
  {
    id: 'ENV-015',
    name: 'InsecureCORSConfiguration',
    description: 'CORS origin is configured as a wildcard (*) or overly permissive value.',
    defaultSeverity: 'medium',
    remediation: 'Restrict CORS_ORIGIN / ALLOWED_ORIGINS to explicit trusted origins.',
    tags: ['environment', 'cors'],
  },
  {
    id: 'ENV-016',
    name: 'InsecureCookieOrSessionConfig',
    description: 'Cookie security flags (Secure/HttpOnly) are disabled or session configuration uses weak defaults.',
    defaultSeverity: 'high',
    remediation: 'Enable Secure and HttpOnly flags and use a strong, randomly generated session secret.',
    tags: ['environment', 'cookies', 'session'],
  },
  {
    id: 'ENV-017',
    name: 'SecurityFeatureDisabled',
    description: 'Authentication, CSRF, or security enforcement is explicitly disabled via environment configuration.',
    defaultSeverity: 'critical',
    remediation: 'Enable authentication and security checks; never disable them in shared or production configs.',
    tags: ['environment', 'auth'],
  },
  {
    id: 'ENV-018',
    name: 'PermissiveWildcardSecurityConfig',
    description: 'A security-sensitive configuration uses a dangerous wildcard or allow-all setting.',
    defaultSeverity: 'medium',
    remediation: 'Replace wildcard allow-all settings with explicit least-privilege allowlists.',
    tags: ['environment', 'wildcard'],
  },

  // D. Missing and inconsistent configuration
  {
    id: 'ENV-019',
    name: 'MissingFromEnvExample',
    description: 'An environment variable is referenced in source code or .env but missing from .env.example.',
    defaultSeverity: 'medium',
    remediation: 'Document the variable in .env.example (with an empty or placeholder value) so environments stay in sync.',
    tags: ['environment', 'consistency'],
  },
  {
    id: 'ENV-020',
    name: 'UnusedEnvExampleVariable',
    description: 'An environment variable is declared in .env.example or .env but never referenced in source code.',
    defaultSeverity: 'info',
    remediation: 'Remove obsolete variables or verify whether they are consumed by external tooling.',
    tags: ['environment', 'maintainability'],
  },
  {
    id: 'ENV-021',
    name: 'InconsistentEnvDefinitions',
    description: 'An environment variable is declared multiple times or inconsistently across environment files.',
    defaultSeverity: 'low',
    remediation: 'Consolidate duplicate declarations and align keys across environment files.',
    tags: ['environment', 'consistency'],
  },
  {
    id: 'ENV-022',
    name: 'MissingRequiredEnvVariable',
    description: 'A required environment variable (from source code or config) is missing or empty.',
    defaultSeverity: 'high',
    remediation: 'Define the required variable with a valid value in your environment configuration.',
    tags: ['environment', 'reliability'],
  },
  {
    id: 'ENV-023',
    name: 'UnsafeFallbackInSourceCode',
    description: 'Source code provides a hardcoded sensitive/insecure fallback value for an environment variable.',
    defaultSeverity: 'high',
    remediation: 'Fail fast when required secrets are missing instead of falling back to hardcoded defaults.',
    tags: ['environment', 'fallback', 'secret'],
  },
  {
    id: 'ENV-024',
    name: 'ConflictingDevProdConfig',
    description: 'Production environment configuration uses development URLs (localhost/http) or conflicts with development expectations.',
    defaultSeverity: 'medium',
    remediation: 'Replace localhost or non-HTTPS development URLs in production configuration with production endpoints.',
    tags: ['environment', 'production'],
  },
  {
    id: 'ENV-025',
    name: 'SuspiciousOrDeprecatedEnvPattern',
    description: 'Environment configuration uses a deprecated or risky variable pattern (e.g., server var accessed in client code).',
    defaultSeverity: 'medium',
    remediation: 'Update the variable usage to match modern framework and security conventions.',
    tags: ['environment', 'framework'],
  },
];

export const ENVIRONMENT_RULE_MAP = new Map<string, EnvironmentRuleDefinition>(
  ENVIRONMENT_RULES.map((r) => [r.id, r])
);

export function toEnvironmentRuleMetadataList(): RuleMetadata[] {
  return ENVIRONMENT_RULES.map((r) => ({
    id: r.id,
    name: r.name,
    scanner: 'environment',
    defaultSeverity: r.defaultSeverity,
    shortDescription: r.description,
    fullDescription: r.description,
    remediation: r.remediation,
    tags: r.tags,
  }));
}
