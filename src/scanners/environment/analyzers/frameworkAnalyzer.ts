// src/scanners/environment/analyzers/frameworkAnalyzer.ts
// Implements ENV-007 through ENV-012 (public variable exposure) and ENV-025 (framework AST misuses).

import { RawFinding } from '../../../core/findings/finding';
import { applyFrameworkRules } from '../../../frameworks/rules';
import { EnvUsage, EnvVar, Framework } from '../../../types';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo, EnvironmentScannerConfig } from '../types';
import { isSensitiveVarName } from '../utils/valueClassifier';

interface PublicPrefixRule {
  prefix: string;
  ruleId: string;
  frameworkName: string;
}

const FRAMEWORK_PUBLIC_PREFIXES: Record<string, PublicPrefixRule> = {
  vite: { prefix: 'VITE_', ruleId: 'ENV-007', frameworkName: 'Vite' },
  nextjs: { prefix: 'NEXT_PUBLIC_', ruleId: 'ENV-008', frameworkName: 'Next.js' },
  react: { prefix: 'REACT_APP_', ruleId: 'ENV-009', frameworkName: 'Create React App' },
  nuxt: { prefix: 'NUXT_PUBLIC_', ruleId: 'ENV-010', frameworkName: 'Nuxt' },
  astro: { prefix: 'PUBLIC_', ruleId: 'ENV-011', frameworkName: 'Astro' },
  sveltekit: { prefix: 'PUBLIC_', ruleId: 'ENV-012', frameworkName: 'SvelteKit' },
};

export function analyzeFrameworkExposure(
  framework: Framework,
  envFiles: readonly EnvFileInfo[],
  usages: readonly EnvUsage[],
  config: EnvironmentScannerConfig
): RawFinding[] {
  const findings: RawFinding[] = [];
  if (framework === 'unknown') return findings;

  const nonExampleVars: EnvVar[] = [];
  for (const ef of envFiles) {
    if (ef.kind === 'example') continue;
    for (const entry of ef.entries) {
      nonExampleVars.push({
        key: entry.key,
        value: entry.value,
        file: entry.file,
        line: entry.line,
      });
    }
  }

  // Check framework public prefixes against sensitive variable names
  const fwRule = FRAMEWORK_PUBLIC_PREFIXES[framework];
  const extraPrefixes = config.additionalPublicPrefixes ?? [];

  for (const v of nonExampleVars) {
    if (fwRule && v.key.startsWith(fwRule.prefix)) {
      if (isSensitiveVarName(v.key, config.sensitiveVarNames, config.allowedPublicVars)) {
        const rule = ENVIRONMENT_RULE_MAP.get(fwRule.ruleId)!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: `${fwRule.frameworkName} public prefix exposes sensitive variable`,
          description: `"${v.key}" uses the ${fwRule.prefix} prefix and will be embedded into client-side bundles, but its name suggests a sensitive credential.`,
          severity: rule.defaultSeverity,
          confidence: 'medium',
          location: { file: v.file, startLine: v.line ?? 1 },
          evidence: `${v.key}=[REDACTED]`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${rule.id}:${v.key}`,
        });
      }
      continue;
    }

    for (const customPrefix of extraPrefixes) {
      if (
        v.key.startsWith(customPrefix) &&
        isSensitiveVarName(v.key, config.sensitiveVarNames, config.allowedPublicVars)
      ) {
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-012')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Public prefix exposes sensitive variable',
          description: `"${v.key}" uses public prefix "${customPrefix}" and suggests a sensitive credential.`,
          severity: rule.defaultSeverity,
          confidence: 'medium',
          location: { file: v.file, startLine: v.line ?? 1 },
          evidence: `${v.key}=[REDACTED]`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `ENV-012:${v.key}`,
        });
      }
    }
  }

  // Reuse existing AST framework rules (server-only var in client file, import.meta.env in Next.js, etc.)
  const legacyWarnings = applyFrameworkRules(framework, nonExampleVars, [...usages]);
  const env025 = ENVIRONMENT_RULE_MAP.get('ENV-025')!;
  for (const w of legacyWarnings) {
    // Avoid duplicating public-prefix warnings already emitted as ENV-007..012
    if (fwRule && w.key.startsWith(fwRule.prefix) && w.severity === 'warning') continue;

    findings.push({
      ruleId: env025.id,
      scanner: 'environment',
      title: `Framework env usage issue (${framework})`,
      description: w.message,
      severity: w.severity === 'error' ? 'high' : w.severity === 'warning' ? 'medium' : 'info',
      confidence: 'high',
      location: { file: w.file ?? nonExampleVars[0]?.file ?? '.env', startLine: w.line ?? 1 },
      remediation: env025.remediation,
      fingerprintDiscriminator: `${framework}:${w.key}:${w.line ?? 1}`,
    });
  }

  return findings;
}
