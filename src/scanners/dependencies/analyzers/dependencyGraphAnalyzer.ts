// src/scanners/dependencies/analyzers/dependencyGraphAnalyzer.ts
// Builds normalized dependency inventory, direct vs transitive classification,
// parent-to-child graph edges, version conflicts, and integrity status.

import {
  DependencyGraph,
  DependencyRecord,
  DependencyScope,
  DependencyScannerConfig,
  ManifestDependency,
  ParsedLockfile,
  ParsedManifest,
  VersionConflict,
} from '../types';

export interface DependencyGraphOptions {
  /** When true (e.g., child workspace sharing a root lockfile), include only packages reachable from this manifest. */
  filterToReachable?: boolean;
}

export function buildDependencyGraph(
  manifest: ParsedManifest,
  lockfile: ParsedLockfile | undefined,
  config: DependencyScannerConfig = {},
  options: DependencyGraphOptions = {}
): DependencyGraph {
  const includeDev = config.includeDevDependencies ?? true;
  const includeOptional = config.includeOptionalDependencies ?? true;
  const includePeer = config.includePeerDependencies ?? true;

  const filteredManifestDeps = manifest.dependencies.filter((d) => {
    if (d.scope === 'dev' && !includeDev) return false;
    if (d.scope === 'optional' && !includeOptional) return false;
    if (d.scope === 'peer' && !includePeer) return false;
    return true;
  });

  const directMap = new Map<string, ManifestDependency[]>();
  for (const d of filteredManifestDeps) {
    directMap.set(d.name, [...(directMap.get(d.name) ?? []), d]);
  }

  const ecosystem = manifest.ecosystem ?? 'npm';
  const edges = new Map<string, string[]>();
  const unresolvedDependencies: ManifestDependency[] = [];
  const unsupportedDependencies: ManifestDependency[] = [];

  // Case 1: No usable lockfile -> resolve exact-pinned manifest entries if self-resolving,
  // otherwise record unresolved/unsupported without inventing versions.
  if (!lockfile || lockfile.malformed || lockfile.unsupported) {
    const records: DependencyRecord[] = [];
    const defaultPm = ecosystem === 'go' ? 'go' : ecosystem === 'pypi' ? 'pip' : (lockfile?.packageManager ?? 'unknown');
    for (const [name, deps] of directMap.entries()) {
      const primary = deps[0];
      if (primary.unsupported) {
        unsupportedDependencies.push(...deps);
        continue;
      }
      if (primary.resolvedVersion) {
        const isDirect = primary.isDirect ?? true;
        const scopes: DependencyScope[] = isDirect
          ? Array.from(new Set(deps.map((d) => d.scope)))
          : ['transitive'];
        records.push({
          ecosystem,
          name,
          installedVersion: primary.resolvedVersion,
          declaredRange: primary.declaredRange,
          packageManager: defaultPm,
          isDirect,
          scopes,
          parents: [],
          introducedBy: [name],
          manifestPath: manifest.relPath,
          lockfilePath: lockfile?.relPath,
          integrity: primary.integrity,
          hasIntegrity: Boolean(primary.integrity && primary.integrity.trim().length > 0),
        });
        continue;
      }

      unresolvedDependencies.push(...deps);
      records.push({
        ecosystem,
        name,
        installedVersion: null,
        declaredRange: primary.declaredRange,
        packageManager: defaultPm,
        isDirect: primary.isDirect ?? true,
        scopes: Array.from(new Set(deps.map((d) => d.scope))),
        parents: [],
        introducedBy: [name],
        manifestPath: manifest.relPath,
        lockfilePath: lockfile?.relPath,
        hasIntegrity: false,
      });
    }

    return {
      ecosystem,
      rootName: manifest.name,
      manifestPath: manifest.relPath,
      lockfilePath: lockfile?.relPath,
      packageManager: defaultPm,
      hasLockfile: Boolean(lockfile),
      records,
      edges,
      conflicts: [],
      unresolvedDependencies,
      unsupportedDependencies,
    };
  }

  // Case 2: Lockfile available -> map name -> versions and build graph
  const byName = new Map<string, typeof lockfile.packages>();
  for (const pkg of lockfile.packages) {
    byName.set(pkg.name, [...(byName.get(pkg.name) ?? []), pkg]);
  }

  // Track parents & introducedBy via BFS from direct manifest dependencies
  const parentsMap = new Map<string, Set<string>>();
  const introducedByMap = new Map<string, Set<string>>();
  const queue: Array<{ pkgId: string; rootDirect: string }> = [];
  const visitedFromRoot = new Set<string>();

  for (const directName of directMap.keys()) {
    const matches = byName.get(directName) ?? [];
    if (matches.length === 0) {
      unresolvedDependencies.push(...(directMap.get(directName) ?? []));
      continue;
    }

    for (const m of matches) {
      const pkgId = `${m.name}@${m.version}`;
      if (!introducedByMap.has(pkgId)) introducedByMap.set(pkgId, new Set());
      introducedByMap.get(pkgId)!.add(directName);

      const visitKey = `${directName}::${pkgId}`;
      if (!visitedFromRoot.has(visitKey)) {
        visitedFromRoot.add(visitKey);
        queue.push({ pkgId, rootDirect: directName });
      }
    }
  }

  while (queue.length > 0) {
    const { pkgId, rootDirect } = queue.shift()!;
    const atIdx = pkgId.startsWith('@') ? pkgId.indexOf('@', 1) : pkgId.indexOf('@');
    const pkgName = pkgId.slice(0, atIdx);
    const pkgVer = pkgId.slice(atIdx + 1);
    const pkgObj = (byName.get(pkgName) ?? []).find((p) => p.version === pkgVer);
    if (!pkgObj) continue;

    const childNames = [
      ...Object.keys(pkgObj.dependencies),
      ...(includeOptional ? Object.keys(pkgObj.optionalDependencies) : []),
    ];

    const childIds: string[] = [];
    for (const childName of childNames) {
      const childCandidates = byName.get(childName) ?? [];
      for (const child of childCandidates) {
        const childId = `${child.name}@${child.version}`;
        childIds.push(childId);

        if (!parentsMap.has(childId)) parentsMap.set(childId, new Set());
        parentsMap.get(childId)!.add(pkgId);

        if (!introducedByMap.has(childId)) introducedByMap.set(childId, new Set());
        introducedByMap.get(childId)!.add(rootDirect);

        const visitKey = `${rootDirect}::${childId}`;
        if (!visitedFromRoot.has(visitKey)) {
          visitedFromRoot.add(visitKey);
          queue.push({ pkgId: childId, rootDirect });
        }
      }
    }
    if (childIds.length > 0) {
      edges.set(pkgId, Array.from(new Set(childIds)));
    }
  }

  const records: DependencyRecord[] = [];
  const versionSetByName = new Map<string, Set<string>>();

  for (const pkg of lockfile.packages) {
    if (!includeDev && pkg.dev) continue;
    if (!includeOptional && pkg.optional) continue;

    const directEntries = directMap.get(pkg.name);
    const isDirect = Boolean(directEntries && directEntries.length > 0);
    const pkgId = `${pkg.name}@${pkg.version}`;

    if (options.filterToReachable && !isDirect && !introducedByMap.has(pkgId)) {
      continue;
    }

    const scopes: DependencyScope[] = isDirect
      ? Array.from(new Set(directEntries!.map((d) => d.scope)))
      : ['transitive'];

    if (!versionSetByName.has(pkg.name)) versionSetByName.set(pkg.name, new Set());
    versionSetByName.get(pkg.name)!.add(pkg.version);

    records.push({
      ecosystem,
      name: pkg.name,
      installedVersion: pkg.version,
      declaredRange: directEntries?.[0]?.declaredRange,
      packageManager: lockfile.packageManager,
      isDirect,
      scopes,
      parents: Array.from(parentsMap.get(pkgId) ?? []),
      introducedBy: Array.from(introducedByMap.get(pkgId) ?? (isDirect ? [pkg.name] : [])),
      lockfilePath: lockfile.relPath,
      manifestPath: manifest.relPath,
      integrity: pkg.integrity,
      hasIntegrity: Boolean(pkg.integrity && pkg.integrity.trim().length > 0),
      deprecated: pkg.deprecated,
    });
  }

  const conflicts: VersionConflict[] = [];
  for (const [name, versions] of versionSetByName.entries()) {
    if (versions.size > 1) {
      conflicts.push({ name, versions: Array.from(versions).sort() });
    }
  }

  return {
    ecosystem,
    rootName: manifest.name,
    manifestPath: manifest.relPath,
    lockfilePath: lockfile.relPath,
    packageManager: lockfile.packageManager,
    hasLockfile: true,
    records,
    edges,
    conflicts,
    unresolvedDependencies,
  };
}
