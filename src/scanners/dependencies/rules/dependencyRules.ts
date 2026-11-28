// src/scanners/dependencies/rules/dependencyRules.ts
// Stable, documented rule definitions DEP-001 through DEP-014.

import { Severity } from '../../../core/findings/finding';
import { RuleMetadata } from '../../../core/rules/ruleMetadata';

export interface DependencyRuleDefinition {
  id: string;
  name: string;
  description: string;
  defaultSeverity: Severity;
  remediation: string;
  tags: string[];
}

export const DEPENDENCY_RULES: readonly DependencyRuleDefinition[] = [
  {
    id: 'DEP-001',
    name: 'CriticalDependencyVulnerability',
    description: 'A resolved dependency version is affected by a known critical-severity vulnerability advisory.',
    defaultSeverity: 'critical',
    remediation: 'Upgrade the affected package to a patched version immediately.',
    tags: ['dependencies', 'vulnerability', 'critical'],
  },
  {
    id: 'DEP-002',
    name: 'HighDependencyVulnerability',
    description: 'A resolved dependency version is affected by a known high-severity vulnerability advisory.',
    defaultSeverity: 'high',
    remediation: 'Upgrade the affected package to a patched version as soon as possible.',
    tags: ['dependencies', 'vulnerability', 'high'],
  },
  {
    id: 'DEP-003',
    name: 'MediumDependencyVulnerability',
    description: 'A resolved dependency version is affected by a known medium-severity vulnerability advisory.',
    defaultSeverity: 'medium',
    remediation: 'Plan an upgrade to a patched version and review exposure in your application.',
    tags: ['dependencies', 'vulnerability', 'medium'],
  },
  {
    id: 'DEP-004',
    name: 'LowDependencyVulnerability',
    description: 'A resolved dependency version is affected by a known low-severity vulnerability advisory.',
    defaultSeverity: 'low',
    remediation: 'Update the package during routine maintenance.',
    tags: ['dependencies', 'vulnerability', 'low'],
  },
  {
    id: 'DEP-005',
    name: 'VulnerableTransitiveDependency',
    description: 'A transitive dependency introduced by a direct dependency is affected by a known vulnerability.',
    defaultSeverity: 'high',
    remediation: 'Upgrade the introducing direct dependency or apply a lockfile override/resolution.',
    tags: ['dependencies', 'transitive', 'vulnerability'],
  },
  {
    id: 'DEP-006',
    name: 'SecurityFixAvailable',
    description: 'A patched version is available for a vulnerable dependency.',
    defaultSeverity: 'info',
    remediation: 'Upgrade the package to one of the fixed versions listed in the advisory.',
    tags: ['dependencies', 'remediation'],
  },
  {
    id: 'DEP-007',
    name: 'ManifestWithoutLockfile',
    description: 'A package.json manifest exists without a corresponding lockfile; installed versions cannot be reliably verified.',
    defaultSeverity: 'medium',
    remediation: 'Generate and commit a lockfile (package-lock.json, pnpm-lock.yaml, or yarn.lock).',
    tags: ['dependencies', 'lockfile', 'reproducibility'],
  },
  {
    id: 'DEP-008',
    name: 'MalformedOrUnsupportedLockfile',
    description: 'A lockfile is malformed or uses an unsupported format version.',
    defaultSeverity: 'medium',
    remediation: 'Regenerate the lockfile using a supported package manager version.',
    tags: ['dependencies', 'lockfile'],
  },
  {
    id: 'DEP-009',
    name: 'UnresolvedDependencyVersion',
    description: 'A declared dependency could not be resolved to an installed version in the lockfile.',
    defaultSeverity: 'low',
    remediation: 'Re-run your package manager install/lockfile sync so all manifest dependencies are resolved.',
    tags: ['dependencies', 'resolution'],
  },
  {
    id: 'DEP-010',
    name: 'DeprecatedPackage',
    description: 'A resolved dependency is marked as deprecated in lockfile metadata.',
    defaultSeverity: 'low',
    remediation: 'Review the deprecation notice and migrate to the recommended replacement package.',
    tags: ['dependencies', 'deprecated'],
  },
  {
    id: 'DEP-011',
    name: 'UnmaintainedPackageAdvisory',
    description: 'A vulnerability advisory explicitly indicates the package is unmaintained or end-of-life.',
    defaultSeverity: 'medium',
    remediation: 'Replace the unmaintained dependency with an actively maintained alternative.',
    tags: ['dependencies', 'unmaintained'],
  },
  {
    id: 'DEP-012',
    name: 'DependencyLicenseReview',
    description: 'A dependency license violates configured license policy or requires manual review.',
    defaultSeverity: 'medium',
    remediation: 'Review the package license for compatibility with your project distribution terms.',
    tags: ['dependencies', 'license'],
  },
  {
    id: 'DEP-013',
    name: 'ConflictingDependencyVersions',
    description: 'Multiple versions of the same package are installed in the dependency graph.',
    defaultSeverity: 'info',
    remediation: 'Deduplicate versions where possible to reduce bundle size and patch surface.',
    tags: ['dependencies', 'versions'],
  },
  {
    id: 'DEP-014',
    name: 'MissingIntegrityMetadata',
    description: 'A lockfile entry is missing cryptographic integrity metadata (e.g., sha512 hash).',
    defaultSeverity: 'low',
    remediation: 'Regenerate the lockfile with integrity hashes enabled to ensure supply-chain verification.',
    tags: ['dependencies', 'integrity'],
  },
];

export const DEPENDENCY_RULE_MAP = new Map<string, DependencyRuleDefinition>(
  DEPENDENCY_RULES.map((r) => [r.id, r])
);

export function toDependencyRuleMetadataList(): RuleMetadata[] {
  return DEPENDENCY_RULES.map((r) => ({
    id: r.id,
    name: r.name,
    scanner: 'dependencies',
    defaultSeverity: r.defaultSeverity,
    shortDescription: r.description,
    fullDescription: r.description,
    remediation: r.remediation,
    tags: r.tags,
  }));
}
