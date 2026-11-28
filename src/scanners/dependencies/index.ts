// src/scanners/dependencies/index.ts
export { DependencyScanner } from './scanner';
export { DEPENDENCY_RULES, DEPENDENCY_RULE_MAP, toDependencyRuleMetadataList } from './rules/dependencyRules';
export { parsePackageJson } from './parsers/packageJsonParser';
export { parsePackageLock } from './parsers/packageLockParser';
export { parsePnpmLock } from './parsers/pnpmLockParser';
export { parseYarnLock } from './parsers/yarnLockParser';
export { buildDependencyGraph } from './analyzers/dependencyGraphAnalyzer';
export { isVersionAffectedByAdvisory } from './analyzers/versionRangeAnalyzer';
export { analyzeLicenses } from './analyzers/licenseAnalyzer';
export { OsvProvider } from './providers/osvProvider';
export { VulnerabilityCache } from './utils/cache';
export { normalizeOsvAdvisory } from './utils/advisoryNormalizer';
export { parseSemver, compareSemver, satisfiesNpmRange } from './utils/versionUtils';
export type {
  PackageManager,
  DependencyEcosystem,
  DependencyScope,
  ManifestDependency,
  ParsedManifest,
  LockfilePackage,
  ParsedLockfile,
  DependencyRecord,
  VersionConflict,
  DependencyGraph,
  DependencyScannerConfig,
} from './types';
export type {
  VulnerabilityProvider,
  VulnerabilityQuery,
  VulnerabilityLookupOptions,
  VulnerabilityLookupResult,
  VulnerabilityLookupStatus,
} from './providers/vulnerabilityProvider';
export type { NormalizedAdvisory, AdvisoryRange, AdvisoryRangeEvent } from './utils/advisoryNormalizer';
