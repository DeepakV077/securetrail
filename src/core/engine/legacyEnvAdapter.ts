// src/core/engine/legacyEnvAdapter.ts
// Compatibility adapter: bridges the existing analyze() environment analyzer
// into the unified Scanner / RawFinding contract without altering legacy behavior.

import { analyze } from '../../analyzer';
import { AnalysisResult } from '../../types';
import { SECURETRAIL_VERSION } from '../version';
import { RawFinding } from '../findings/finding';
import { redactSecret } from '../../utils/redaction/redactor';
import { ScanContext, Scanner, ScannerOutput } from './scanContext';

/**
 * Convert a legacy AnalysisResult into normalized RawFindings.
 * Ensures all secret values are redacted before entering the unified model.
 */
export function analysisResultToRawFindings(result: AnalysisResult): {
  findings: RawFinding[];
  knownSecrets: string[];
} {
  const findings: RawFinding[] = [];
  const knownSecrets = result.allDeclared
    .map((v) => v.value)
    .filter((v): v is string => typeof v === 'string' && v.length >= 4);

  for (const v of result.dead) {
    findings.push({
      ruleId: 'SEC-ENV-001',
      scanner: 'environment',
      title: 'Dead environment variable',
      description: `"${v.key}" is declared in .env but never referenced in source code.`,
      severity: 'low',
      confidence: 'high',
      location: { file: v.file, startLine: v.line ?? 1 },
      evidence: `${v.key}=${redactSecret(v.value)}`,
      remediation: `Remove unused variable "${v.key}" from ${v.file} or reference it in source code.`,
      fingerprintDiscriminator: v.key,
    });
  }

  for (const u of result.missing) {
    findings.push({
      ruleId: 'SEC-ENV-002',
      scanner: 'environment',
      title: 'Missing environment variable',
      description: `"${u.key}" is accessed via ${u.accessPattern} but is not declared in .env.`,
      severity: 'high',
      confidence: 'high',
      location: {
        file: u.file,
        startLine: u.line || 1,
        startColumn: u.column,
      },
      evidence: u.accessPattern,
      remediation: `Declare "${u.key}" in your .env and .env.example files.`,
      fingerprintDiscriminator: u.key,
    });
  }

  for (const v of result.empty) {
    findings.push({
      ruleId: 'SEC-ENV-003',
      scanner: 'environment',
      title: 'Empty environment variable',
      description: `"${v.key}" is declared without a value.`,
      severity: 'medium',
      confidence: 'high',
      location: { file: v.file, startLine: v.line ?? 1 },
      evidence: `${v.key}=`,
      remediation: `Provide a valid value for "${v.key}" or remove it if optional.`,
      fingerprintDiscriminator: v.key,
    });
  }

  for (const d of result.duplicates) {
    const first = d.occurrences[0];
    findings.push({
      ruleId: 'SEC-ENV-004',
      scanner: 'environment',
      title: 'Duplicate environment variable',
      description: `"${d.key}" is declared ${d.occurrences.length} times; the last declaration overrides earlier ones.`,
      severity: 'low',
      confidence: 'high',
      location: { file: first?.file ?? '.env', startLine: first?.line ?? 1 },
      evidence: `${d.key}=${redactSecret(first?.value)}`,
      remediation: `Consolidate duplicate declarations of "${d.key}" into a single entry.`,
      fingerprintDiscriminator: d.key,
    });
  }

  for (const w of result.warnings) {
    findings.push({
      ruleId: 'SEC-ENV-005',
      scanner: 'environment',
      title: 'Framework environment misconfiguration',
      description: w.message,
      severity: w.severity === 'error' ? 'high' : w.severity === 'warning' ? 'medium' : 'info',
      confidence: 'high',
      location: { file: w.file ?? result.projectRoot, startLine: w.line ?? 1 },
      remediation: 'Follow framework-specific environment variable prefix and scoping conventions.',
      fingerprintDiscriminator: `${w.key}:${w.severity}`,
    });
  }

  for (const s of result.securityIssues) {
    findings.push({
      ruleId: s.type === 'gitignore' ? 'SEC-ENV-006' : 'SEC-SECRET-LEGACY-001',
      scanner: 'environment',
      title: s.type === 'gitignore' ? 'Exposed .env in Git' : 'Potential exposed secret in .env',
      description: s.message,
      severity: s.severity === 'critical' ? 'critical' : 'high',
      confidence: 'medium',
      location: { file: s.file ?? result.projectRoot, startLine: s.line ?? 1 },
      evidence: s.key ? `${s.key}=${redactSecret('redacted')}` : undefined,
      remediation:
        s.type === 'gitignore'
          ? 'Add .env* to .gitignore immediately and rotate any committed secrets.'
          : 'Ensure this file is gitignored and never commit real credentials.',
      fingerprintDiscriminator: s.key ?? s.type,
    });
  }

  return { findings, knownSecrets };
}

/**
 * Compatibility Scanner wrapping the existing analyze() function.
 */
export class LegacyEnvironmentScanner implements Scanner {
  public readonly id = 'environment' as const;
  public readonly name = 'Environment Variable Analyzer (Compat)';
  public readonly version = SECURETRAIL_VERSION;
  public readonly supportedExtensions = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const result = await analyze({
      root: context.projectRoot,
      envFile: context.envFile,
      envExampleFile: context.envExampleFile,
      framework: context.framework,
      include: context.config.include,
      exclude: context.config.excludeDirs,
    });

    const { findings, knownSecrets } = analysisResultToRawFindings(result);
    return {
      findings,
      knownSecrets,
    };
  }
}
