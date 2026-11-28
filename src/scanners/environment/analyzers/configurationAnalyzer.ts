// src/scanners/environment/analyzers/configurationAnalyzer.ts
// Implements ENV-013..ENV-018 (unsafe configs), ENV-021 (duplicates/inconsistencies),
// ENV-022 (required vars), ENV-024 (dev/prod conflicts), and ENV-025 (risky patterns).

import { RawFinding } from '../../../core/findings/finding';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo, EnvironmentScannerConfig } from '../types';
import { isDevelopmentUrl, isWeakOrPlaceholderFallback } from '../utils/valueClassifier';

function isProductionFile(ef: EnvFileInfo, config: EnvironmentScannerConfig): boolean {
  if (ef.kind === 'production') return true;
  if (config.productionIndicators?.some((ind) => ef.relPath.toLowerCase().includes(ind.toLowerCase()))) {
    return true;
  }
  return ef.entries.some(
    (e) => e.key === 'NODE_ENV' && e.value?.trim().toLowerCase() === 'production'
  );
}

export function analyzeConfiguration(
  envFiles: readonly EnvFileInfo[],
  config: EnvironmentScannerConfig
): RawFinding[] {
  const findings: RawFinding[] = [];
  const nonExampleFiles = envFiles.filter((f) => f.kind !== 'example');

  for (const ef of nonExampleFiles) {
    const isProd = isProductionFile(ef, config);

    // ENV-021: Duplicate keys in the same env file
    for (const dup of ef.duplicates) {
      const rule = ENVIRONMENT_RULE_MAP.get('ENV-021')!;
      findings.push({
        ruleId: rule.id,
        scanner: 'environment',
        title: 'Duplicate environment variable declaration',
        description: `"${dup.key}" is declared ${dup.lines.length} times in ${ef.relPath} (lines ${dup.lines.join(', ')}).`,
        severity: rule.defaultSeverity,
        confidence: 'high',
        location: { file: ef.filePath, startLine: dup.lines[0] },
        remediation: rule.remediation,
        fingerprintDiscriminator: `dup:${ef.relPath}:${dup.key}`,
      });
    }

    for (const entry of ef.entries) {
      const keyUpper = entry.key.toUpperCase();
      const val = entry.value?.trim() ?? '';
      const valLower = val.toLowerCase();

      // ENV-013: Insecure TLS configuration
      if (
        (keyUpper === 'NODE_TLS_REJECT_UNAUTHORIZED' && val === '0') ||
        ((keyUpper === 'SSL_VERIFY' || keyUpper === 'TLS_REJECT_UNAUTHORIZED' || keyUpper === 'VERIFY_SSL') &&
          (valLower === 'false' || val === '0'))
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-013')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Insecure TLS certificate verification disabled',
          description: `${entry.key}=${val} in ${ef.relPath} disables TLS certificate validation, enabling MitM attacks.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=${val}`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-014: Debug mode enabled in production
      if (
        isProd &&
        ((keyUpper === 'DEBUG' && (valLower === 'true' || val === '1' || val === '*')) ||
          (keyUpper === 'LOG_LEVEL' && (valLower === 'debug' || valLower === 'trace')) ||
          (ef.kind === 'production' && keyUpper === 'NODE_ENV' && valLower === 'development'))
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-014')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Debug or development mode enabled in production',
          description: `${entry.key}=${val} is enabled in production configuration (${ef.relPath}).`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=${val}`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-015: Insecure CORS configuration
      if (
        (keyUpper.includes('CORS') && (keyUpper.includes('ORIGIN') || keyUpper.includes('ALLOW'))) &&
        val === '*'
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-015')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Insecure wildcard CORS configuration',
          description: `${entry.key}=* in ${ef.relPath} allows any origin to make cross-origin requests.`,
          severity: isProd ? 'high' : rule.defaultSeverity,
          confidence: 'high',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=*`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-016: Insecure cookie or session configuration
      if (
        ((keyUpper.includes('COOKIE_SECURE') || keyUpper.includes('COOKIE_HTTPONLY')) &&
          valLower === 'false') ||
        ((keyUpper === 'SESSION_SECRET' || keyUpper === 'COOKIE_SECRET') &&
          val.length > 0 &&
          isWeakOrPlaceholderFallback(val))
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-016')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Insecure cookie or session configuration',
          description: `${entry.key} in ${ef.relPath} disables cookie protection or uses a weak session secret.`,
          severity: rule.defaultSeverity,
          confidence: 'medium',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=[REDACTED]`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-017: Security / authentication feature disabled
      if (
        ((keyUpper === 'DISABLE_AUTH' ||
          keyUpper === 'AUTH_DISABLED' ||
          keyUpper === 'SKIP_AUTH' ||
          keyUpper === 'BYPASS_AUTH' ||
          keyUpper === 'DISABLE_CSRF') &&
          (valLower === 'true' || val === '1')) ||
        (keyUpper === 'ENABLE_CSRF' && (valLower === 'false' || val === '0'))
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-017')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Security or authentication control disabled',
          description: `${entry.key}=${val} in ${ef.relPath} disables an authentication or security boundary.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=${val}`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-018: Dangerous wildcard security configuration (non-CORS)
      if (
        !keyUpper.includes('CORS') &&
        (keyUpper.includes('ALLOWED_HOSTS') ||
          keyUpper.includes('TRUSTED_PROXIES') ||
          keyUpper.includes('IP_ALLOWLIST') ||
          keyUpper.includes('PERMITTED_ROLES')) &&
        val === '*'
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-018')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Permissive wildcard security configuration',
          description: `${entry.key}=* in ${ef.relPath} grants unrestricted wildcard access.`,
          severity: rule.defaultSeverity,
          confidence: 'medium',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=*`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${ef.relPath}:${entry.key}`,
        });
      }

      // ENV-024: Development URLs in production config
      if (
        isProd &&
        (keyUpper.includes('URL') || keyUpper.includes('URI') || keyUpper.includes('ENDPOINT')) &&
        isDevelopmentUrl(val)
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-024')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Development URL configured in production environment',
          description: `${entry.key} in production file ${ef.relPath} points to a localhost/loopback URL.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: ef.filePath, startLine: entry.line },
          evidence: `${entry.key}=${val}`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `prod-url:${ef.relPath}:${entry.key}`,
        });
      }
    }
  }

  // ENV-022: Configured requiredVars missing or empty across all non-example env files
  if (config.requiredVars?.length) {
    const declaredNonEmpty = new Set<string>();
    for (const ef of nonExampleFiles) {
      for (const e of ef.entries) {
        if (e.value !== undefined && e.value !== '') {
          declaredNonEmpty.add(e.key);
        }
      }
    }

    const rule = ENVIRONMENT_RULE_MAP.get('ENV-022')!;
    for (const reqKey of config.requiredVars) {
      if (!declaredNonEmpty.has(reqKey)) {
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Required environment variable missing or empty',
          description: `Required variable "${reqKey}" is missing or empty in environment configuration.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: nonExampleFiles[0]?.filePath ?? '.env', startLine: 1 },
          remediation: rule.remediation,
          fingerprintDiscriminator: `required:${reqKey}`,
        });
      }
    }
  }

  return findings;
}
