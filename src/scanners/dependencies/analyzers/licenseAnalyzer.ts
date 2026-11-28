// src/scanners/dependencies/analyzers/licenseAnalyzer.ts
// Evaluates actual license metadata against configurable license policies (DEP-012).
// Never guesses or infers missing licenses.

import { RawFinding } from '../../../core/findings/finding';
import { DEPENDENCY_RULE_MAP } from '../rules/dependencyRules';
import { DependencyScannerConfig, ParsedManifest } from '../types';

const DEFAULT_REVIEW_LICENSES = ['GPL-3.0', 'GPL-3.0-only', 'AGPL-3.0', 'AGPL-3.0-only', 'SSPL-1.0'];

export function analyzeLicenses(
  manifest: ParsedManifest,
  config: DependencyScannerConfig
): { findings: RawFinding[]; missingLicenseMetadata: boolean } {
  if (!config.licenseAnalysis) {
    return { findings: [], missingLicenseMetadata: false };
  }

  if (!manifest.license) {
    return { findings: [], missingLicenseMetadata: true };
  }

  const rule = DEPENDENCY_RULE_MAP.get('DEP-012')!;
  const blocked = new Set((config.blockedLicenses ?? DEFAULT_REVIEW_LICENSES).map((l) => l.toUpperCase()));
  const allowed = config.allowedLicenses?.length
    ? new Set(config.allowedLicenses.map((l) => l.toUpperCase()))
    : null;

  const licUpper = manifest.license.trim().toUpperCase();
  const isBlocked = blocked.has(licUpper);
  const isNotAllowed = allowed !== null && !allowed.has(licUpper);

  if (isBlocked || isNotAllowed) {
    return {
      findings: [
        {
          ruleId: rule.id,
          scanner: 'dependencies',
          title: 'Project license requires review',
          description: `Manifest ${manifest.relPath} declares license "${manifest.license}", which violates the configured license policy.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: manifest.filePath, startLine: 1 },
          evidence: `license: "${manifest.license}"`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `license:${manifest.relPath}:${manifest.license}`,
          metadata: {
            packageName: manifest.name ?? 'root',
            license: manifest.license,
          },
        },
      ],
      missingLicenseMetadata: false,
    };
  }

  return { findings: [], missingLicenseMetadata: false };
}
