// src/scanners/dependencies/types.ts
// Types for Milestone 4 Dependency Vulnerability Scanner (Stage 2+ inventory & config).

export type PackageManager = 'npm' | 'pnpm' | 'yarn';
export type DependencyEcosystem = 'npm';
export type DependencyScope = 'prod' | 'dev' | 'optional' | 'peer' | 'transitive';

export interface ManifestDependency {
  name: string;
  declaredRange: string;
  scope: 'prod' | 'dev' | 'optional' | 'peer';
}

export interface ParsedManifest {
  filePath: string;
  relPath: string;
  name?: string;
  version?: string;
  license?: string;
  dependencies: ManifestDependency[];
  malformed?: boolean;
  error?: string;
}

export interface LockfilePackage {
  name: string;
  version: string;
  resolved?: string;
  integrity?: string;
  deprecated?: string;
  dependencies: Record<string, string>;
  optionalDependencies: Record<string, string>;
  dev?: boolean;
  optional?: boolean;
}

export interface ParsedLockfile {
  packageManager: PackageManager;
  lockfileVersion: string;
  filePath: string;
  relPath: string;
  packages: LockfilePackage[];
  malformed?: boolean;
  unsupported?: boolean;
  error?: string;
}

export interface DependencyRecord {
  ecosystem: DependencyEcosystem;
  name: string;
  installedVersion: string | null;
  declaredRange?: string;
  packageManager: PackageManager | 'unknown';
  isDirect: boolean;
  scopes: DependencyScope[];
  parents: string[];
  introducedBy: string[];
  lockfilePath?: string;
  manifestPath: string;
  integrity?: string;
  hasIntegrity: boolean;
  deprecated?: string;
}

export interface VersionConflict {
  name: string;
  versions: string[];
}

export interface DependencyGraph {
  rootName?: string;
  manifestPath: string;
  lockfilePath?: string;
  packageManager: PackageManager | 'unknown';
  hasLockfile: boolean;
  records: DependencyRecord[];
  edges: Map<string, string[]>;
  conflicts: VersionConflict[];
  unresolvedDependencies: ManifestDependency[];
}

export interface DependencyScannerConfig {
  enabled?: boolean;
  vulnerabilityLookup?: boolean;
  provider?: 'osv';
  offline?: boolean;
  timeoutMs?: number;
  cacheTtlMs?: number;
  maxConcurrency?: number;
  includeDevDependencies?: boolean;
  includeOptionalDependencies?: boolean;
  includePeerDependencies?: boolean;
  licenseAnalysis?: boolean;
  allowedLicenses?: string[];
  blockedLicenses?: string[];
}
