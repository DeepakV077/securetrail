// src/scanners/dependencies/types.ts
// Types for Milestone 4 Dependency Vulnerability Scanner (Stage 2+ inventory & config).

export type PackageManager = 'npm' | 'pnpm' | 'yarn' | 'pip' | 'go';
export type DependencyEcosystem = 'npm' | 'pypi' | 'go';
export type DependencyScope = 'prod' | 'dev' | 'optional' | 'peer' | 'transitive';

export interface ManifestDependency {
  name: string;
  declaredRange: string;
  scope: 'prod' | 'dev' | 'optional' | 'peer';
  /** Exact version resolved directly from manifest (e.g. PyPI == or Go go.mod) */
  resolvedVersion?: string;
  /** Whether this dependency is direct (true) or indirect/transitive (false) */
  isDirect?: boolean;
  /** True when dependency uses VCS/URL/local path and cannot be queried in OSV */
  unsupported?: boolean;
  unsupportedReason?: string;
  /** Optional integrity hash (e.g. from go.sum or --hash) */
  integrity?: string;
  line?: number;
}

export interface ParsedManifest {
  ecosystem?: DependencyEcosystem;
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
  ecosystem?: DependencyEcosystem;
  rootName?: string;
  manifestPath: string;
  lockfilePath?: string;
  packageManager: PackageManager | 'unknown';
  hasLockfile: boolean;
  records: DependencyRecord[];
  edges: Map<string, string[]>;
  conflicts: VersionConflict[];
  unresolvedDependencies: ManifestDependency[];
  unsupportedDependencies?: ManifestDependency[];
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
