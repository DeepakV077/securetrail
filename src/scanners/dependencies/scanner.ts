// src/scanners/dependencies/scanner.ts
// DependencyScanner implementing the unified Scanner contract.
// Reuses Stage 2 parsers/graph and Stage 3 OSV provider, range matching, and cache.

import * as path from 'path';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
import { SECURETRAIL_VERSION } from '../../core/version';
import { RawFinding, Severity } from '../../core/findings/finding';
import { normalizeRelativePath } from '../../core/findings/fingerprint';
import { readFileSafe, walkFilesSafe } from '../../utils/filesystem/safeFs';
import { buildDependencyGraph } from './analyzers/dependencyGraphAnalyzer';
import { analyzeLicenses } from './analyzers/licenseAnalyzer';
import { isVersionAffectedByAdvisory } from './analyzers/versionRangeAnalyzer';
import { parsePackageJson } from './parsers/packageJsonParser';
import { parsePackageLock } from './parsers/packageLockParser';
import { parsePnpmLock } from './parsers/pnpmLockParser';
import { parseYarnLock } from './parsers/yarnLockParser';
import { OsvProvider } from './providers/osvProvider';
import { VulnerabilityProvider, VulnerabilityQuery } from './providers/vulnerabilityProvider';
import { DEPENDENCY_RULE_MAP } from './rules/dependencyRules';
import { DependencyScannerConfig, ParsedLockfile } from './types';
import { VulnerabilityCache } from './utils/cache';
import { WorkspaceLockfileResolver } from './utils/lockfileResolver';

function computeDependencyPaths(
  edges: Map<string, string[]>,
  allRecords: ReadonlyArray<{ name: string; installedVersion: string | null }>,
  directIntroducers: readonly string[],
  targetPkgId: string
): string[][] {
  const paths: string[][] = [];
  const versionByName = new Map<string, string[]>();
  for (const r of allRecords) {
    if (r.installedVersion) {
      versionByName.set(r.name, [...(versionByName.get(r.name) ?? []), `${r.name}@${r.installedVersion}`]);
    }
  }

  for (const rootName of directIntroducers) {
    const startIds = versionByName.get(rootName) ?? [];
    for (const startId of startIds) {
      if (startId === targetPkgId) {
        paths.push([targetPkgId]);
        continue;
      }
      // BFS shortest path in graph.edges from startId to targetPkgId
      const queue: string[][] = [[startId]];
      const visited = new Set<string>([startId]);
      let found: string[] | null = null;
      while (queue.length > 0 && !found) {
        const curPath = queue.shift()!;
        const tail = curPath[curPath.length - 1];
        const children = edges.get(tail) ?? [];
        for (const child of children) {
          if (child === targetPkgId) {
            found = [...curPath, child];
            break;
          }
          if (!visited.has(child) && curPath.length < 12) {
            visited.add(child);
            queue.push([...curPath, child]);
          }
        }
      }
      if (found) {
        paths.push(found);
      }
    }
  }

  return paths;
}

function mapSeverityToVulnRuleId(severity: Severity): string {
  switch (severity) {
    case 'critical': return 'DEP-001';
    case 'high': return 'DEP-002';
    case 'medium': return 'DEP-003';
    default: return 'DEP-004';
  }
}

export class DependencyScanner implements Scanner {
  public readonly id = 'dependencies' as const;
  public readonly name = 'Dependency Vulnerability Scanner';
  public readonly version = SECURETRAIL_VERSION;
  public readonly supportedExtensions: readonly string[] = [];

  private defaultProviderCacheTtlMs?: number;
  private defaultProvider?: OsvProvider;

  constructor(
    private readonly defaultConfig: DependencyScannerConfig = {},
    private readonly injectedProvider?: VulnerabilityProvider
  ) { }

  private getProvider(cacheTtlMs?: number): VulnerabilityProvider {
    if (this.injectedProvider) return this.injectedProvider;
    if (!this.defaultProvider || this.defaultProviderCacheTtlMs !== cacheTtlMs) {
      this.defaultProviderCacheTtlMs = cacheTtlMs;
      this.defaultProvider = new OsvProvider({
        cache: new VulnerabilityCache({ ttlMs: cacheTtlMs }),
      });
    }
    return this.defaultProvider;
  }

  async scan(context: ScanContext): Promise<ScannerOutput> {
    const cfg: DependencyScannerConfig = {
      ...this.defaultConfig,
      ...(context.config.dependencies ?? {}),
      ...(context.dependenciesConfig ?? {}),
      ...(context.offline !== undefined ? { offline: context.offline } : {}),
    };

    if (cfg.enabled === false) {
      return {
        findings: [],
        diagnostics: [
          {
            level: 'info',
            code: 'DEP_SCANNER_DISABLED',
            message: 'Dependency scanner disabled by configuration.',
          },
        ],
      };
    }

    const diagnostics: ScannerDiagnostic[] = [];
    let partial = false;

    let files = context.files;
    if (!files) {
      const walk = await walkFilesSafe(context.projectRoot, {
        excludeDirs: context.config.excludeDirs,
        followSymlinks: context.config.followSymlinks,
        maxFileSizeBytes: context.config.maxFileSizeBytes,
        maxFiles: context.config.maxFiles,
      });
      files = walk.files;
      for (const d of walk.diagnostics) {
        diagnostics.push({
          level: d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' ? 'error' : 'warning',
          message: d.message,
          file: d.file,
          code: d.code,
        });
        if (d.code === 'PERMISSION_DENIED' || d.code === 'READ_ERROR' || d.code === 'MAX_FILES_REACHED') {
          partial = true;
        }
      }
    }

    // Locate package.json manifests (excluding anything inside node_modules)
    const manifestFiles = files.filter(
      (f) =>
        path.basename(f).toLowerCase() === 'package.json' &&
        !f.replace(/\\/g, '/').includes('/node_modules/')
    );

    if (manifestFiles.length === 0) {
      return { findings: [], diagnostics, partial };
    }

    const rawFindings: RawFinding[] = [];
    const emitFinding = (finding: RawFinding) => {
      rawFindings.push(finding);
      context.onPartialFinding?.(finding);
    };

    if (context.abortSignal?.aborted) {
      diagnostics.push({
        level: 'warning',
        code: 'SCANNER_CANCELLED',
        message: 'Dependency scanner cancelled before scanning manifests.',
      });
      return { findings: rawFindings, diagnostics, partial: true };
    }

    const lookupProvider = this.getProvider(cfg.cacheTtlMs);
    const lockfileResolver = new WorkspaceLockfileResolver(context.projectRoot, files);
    const parsedLockfileCache = new Map<string, ParsedLockfile | null>();
    const reportedAmbiguousDirs = new Set<string>();
    const reportedBadLockfiles = new Set<string>();

    for (const manifestPath of manifestFiles) {
      if (
        context.abortSignal?.aborted ||
        (context.deadlineAt !== undefined && Date.now() >= context.deadlineAt)
      ) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'SCANNER_CANCELLED',
          message: 'Dependency scanner aborted before completing all manifests.',
        });
        return { findings: rawFindings, diagnostics, partial: true };
      }
      const relManifest = normalizeRelativePath(context.projectRoot, manifestPath);
      const manifestRead = readFileSafe(manifestPath, context.projectRoot, context.config.maxFileSizeBytes);
      if (!manifestRead.ok || manifestRead.content === undefined) {
        if (manifestRead.diagnostic) {
          diagnostics.push({
            level: 'error',
            message: manifestRead.diagnostic.message,
            file: manifestRead.diagnostic.file,
            code: manifestRead.diagnostic.code,
          });
          partial = true;
        }
        continue;
      }

      const manifest = parsePackageJson(manifestRead.content, manifestPath, relManifest);
      if (manifest.malformed) {
        diagnostics.push({
          level: 'error',
          code: 'MANIFEST_MALFORMED',
          file: relManifest,
          message: manifest.error ?? `Malformed manifest ${relManifest}`,
        });
        partial = true;
        continue;
      }

      // License analysis (DEP-012)
      const licenseRes = analyzeLicenses(manifest, cfg);
      for (const lf of licenseRes.findings) emitFinding(lf);
      if (licenseRes.missingLicenseMetadata) {
        diagnostics.push({
          level: 'info',
          code: 'LICENSE_METADATA_MISSING',
          file: relManifest,
          message: `License metadata missing in ${relManifest}; skipped license policy check.`,
        });
      }

      // Resolve sibling or ancestor workspace-root lockfile (without re-parsing shared lockfiles)
      const resolution = lockfileResolver.resolveForManifest(manifestPath);
      if (resolution.ambiguousInDir && resolution.ambiguousInDir.length > 1) {
        const ambigDir = path.dirname(resolution.ambiguousInDir[0].filePath);
        if (!reportedAmbiguousDirs.has(ambigDir)) {
          reportedAmbiguousDirs.add(ambigDir);
          const names = resolution.ambiguousInDir.map((c) => c.name).join(', ');
          diagnostics.push({
            level: 'warning',
            code: 'AMBIGUOUS_LOCKFILE',
            file: normalizeRelativePath(context.projectRoot, resolution.ambiguousInDir[0].filePath),
            message: `Multiple lockfiles detected (${names}) in ${normalizeRelativePath(context.projectRoot, ambigDir) || '.'}; using ${resolution.selected?.name}.`,
          });
        }
      }

      let parsedLockfile: ParsedLockfile | undefined;
      if (resolution.selected) {
        const absLockPath = path.resolve(resolution.selected.filePath);
        if (parsedLockfileCache.has(absLockPath)) {
          parsedLockfile = parsedLockfileCache.get(absLockPath) ?? undefined;
        } else {
          const lockRead = readFileSafe(
            absLockPath,
            context.projectRoot,
            Math.max(context.config.maxFileSizeBytes, 5 * 1024 * 1024)
          );
          if (!lockRead.ok || lockRead.content === undefined) {
            if (lockRead.diagnostic) {
              diagnostics.push({
                level: 'error',
                code: lockRead.diagnostic.code,
                file: lockRead.diagnostic.file,
                message: lockRead.diagnostic.message,
              });
              partial = true;
            }
            parsedLockfileCache.set(absLockPath, null);
          } else {
            const relLock = normalizeRelativePath(context.projectRoot, absLockPath);
            if (resolution.selected.pm === 'npm') {
              parsedLockfile = parsePackageLock(lockRead.content, absLockPath, relLock);
            } else if (resolution.selected.pm === 'pnpm') {
              parsedLockfile = parsePnpmLock(lockRead.content, absLockPath, relLock);
            } else {
              parsedLockfile = parseYarnLock(lockRead.content, absLockPath, relLock);
            }
            parsedLockfileCache.set(absLockPath, parsedLockfile);
          }
        }
      }

      // DEP-007: Manifest without lockfile
      if (!parsedLockfile) {
        const rule = DEPENDENCY_RULE_MAP.get('DEP-007')!;
        emitFinding({
          ruleId: rule.id,
          scanner: 'dependencies',
          title: 'Dependency manifest exists without a lockfile',
          description: `${relManifest} has no lockfile (package-lock.json, pnpm-lock.yaml, or yarn.lock). Installed versions cannot be reliably resolved.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: manifestPath, startLine: 1 },
          remediation: rule.remediation,
          fingerprintDiscriminator: `no-lockfile:${relManifest}`,
        });
      } else if ((parsedLockfile.malformed || parsedLockfile.unsupported) && !reportedBadLockfiles.has(parsedLockfile.filePath)) {
        // DEP-008: Malformed or unsupported lockfile
        reportedBadLockfiles.add(parsedLockfile.filePath);
        const rule = DEPENDENCY_RULE_MAP.get('DEP-008')!;
        partial = true;
        emitFinding({
          ruleId: rule.id,
          scanner: 'dependencies',
          title: parsedLockfile.unsupported ? 'Unsupported lockfile version' : 'Malformed lockfile',
          description: parsedLockfile.error ?? `Lockfile ${parsedLockfile.relPath} could not be parsed.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: parsedLockfile.filePath, startLine: 1 },
          remediation: rule.remediation,
          fingerprintDiscriminator: `bad-lockfile:${parsedLockfile.relPath}`,
        });
      }

      const graph = buildDependencyGraph(manifest, parsedLockfile, cfg, {
        filterToReachable:
          resolution.isSharedWorkspaceLockfile || Boolean(resolution.isWorkspaceRootManifest),
      });

      // DEP-009: Unresolved dependency versions when a valid lockfile is present
      if (parsedLockfile && !parsedLockfile.malformed && !parsedLockfile.unsupported) {
        const dep009 = DEPENDENCY_RULE_MAP.get('DEP-009')!;
        for (const unres of graph.unresolvedDependencies) {
          rawFindings.push({
            ruleId: dep009.id,
            scanner: 'dependencies',
            title: 'Dependency version cannot be reliably resolved',
            description: `Declared dependency "${unres.name}" (${unres.declaredRange}) in ${relManifest} was not found in ${parsedLockfile.relPath}.`,
            severity: dep009.defaultSeverity,
            confidence: 'high',
            location: { file: manifestPath, startLine: 1 },
            remediation: dep009.remediation,
            fingerprintDiscriminator: `unresolved:${relManifest}:${unres.name}`,
            metadata: { packageName: unres.name, declaredRange: unres.declaredRange },
          });
        }
      }

      // DEP-013: Conflicting installed versions (informational)
      const dep013 = DEPENDENCY_RULE_MAP.get('DEP-013')!;
      for (const conflict of graph.conflicts) {
        rawFindings.push({
          ruleId: dep013.id,
          scanner: 'dependencies',
          title: 'Conflicting installed versions of dependency',
          description: `Package "${conflict.name}" is installed with multiple versions: ${conflict.versions.join(', ')}.`,
          severity: dep013.defaultSeverity,
          confidence: 'high',
          location: { file: parsedLockfile?.filePath ?? manifestPath, startLine: 1 },
          remediation: dep013.remediation,
          fingerprintDiscriminator: `conflict:${relManifest}:${conflict.name}`,
          metadata: { packageName: conflict.name, versions: conflict.versions },
        });
      }

      // DEP-010 (deprecated) & DEP-014 (missing integrity)
      const dep010 = DEPENDENCY_RULE_MAP.get('DEP-010')!;
      const dep014 = DEPENDENCY_RULE_MAP.get('DEP-014')!;
      const resolvedQueries: VulnerabilityQuery[] = [];
      const recordsByKey = new Map<string, typeof graph.records>();

      for (const rec of graph.records) {
        if (!rec.installedVersion) continue;

        const key = VulnerabilityCache.buildKey(rec.ecosystem, rec.name, rec.installedVersion);
        recordsByKey.set(key, [...(recordsByKey.get(key) ?? []), rec]);
        resolvedQueries.push({ ecosystem: rec.ecosystem, name: rec.name, version: rec.installedVersion });

        if (rec.deprecated) {
          rawFindings.push({
            ruleId: dep010.id,
            scanner: 'dependencies',
            title: `Deprecated package: ${rec.name}@${rec.installedVersion}`,
            description: `Package ${rec.name}@${rec.installedVersion} is marked deprecated: ${rec.deprecated}`,
            severity: dep010.defaultSeverity,
            confidence: 'high',
            location: { file: parsedLockfile?.filePath ?? manifestPath, startLine: 1 },
            remediation: dep010.remediation,
            fingerprintDiscriminator: `deprecated:${rec.name}:${rec.installedVersion}`,
            metadata: { packageName: rec.name, installedVersion: rec.installedVersion },
          });
        }

        if (parsedLockfile && !parsedLockfile.malformed && !parsedLockfile.unsupported && !rec.hasIntegrity) {
          rawFindings.push({
            ruleId: dep014.id,
            scanner: 'dependencies',
            title: `Missing integrity metadata: ${rec.name}@${rec.installedVersion}`,
            description: `Lockfile entry for ${rec.name}@${rec.installedVersion} lacks an integrity hash.`,
            severity: dep014.defaultSeverity,
            confidence: 'high',
            location: { file: parsedLockfile.filePath, startLine: 1 },
            remediation: dep014.remediation,
            fingerprintDiscriminator: `integrity:${parsedLockfile.relPath}:${rec.name}:${rec.installedVersion}`,
            metadata: { packageName: rec.name, installedVersion: rec.installedVersion },
          });
        }
      }

      // Vulnerability lookup via OSV / VulnerabilityProvider
      if (resolvedQueries.length > 0) {
        const lookupRes = await lookupProvider.lookupBatch(resolvedQueries, {
          offline: cfg.offline,
          enabled: cfg.vulnerabilityLookup,
          timeoutMs: cfg.timeoutMs,
          maxConcurrency: cfg.maxConcurrency,
          abortSignal: context.abortSignal,
        });

        for (const d of lookupRes.diagnostics) {
          diagnostics.push({
            level:
              lookupRes.status === 'failed'
                ? 'error'
                : lookupRes.status === 'partial'
                  ? 'warning'
                  : 'info',
            code: `VULN_LOOKUP_${lookupRes.status.toUpperCase()}`,
            file: relManifest,
            message: d,
          });
        }

        if (lookupRes.status === 'failed' || lookupRes.status === 'partial') {
          partial = true;
        }

        if (lookupRes.status === 'success' || lookupRes.status === 'partial') {
          for (const [key, advisories] of lookupRes.advisoriesByPackage.entries()) {
            const matchingRecs = recordsByKey.get(key) ?? [];
            if (matchingRecs.length === 0) continue;
            const rec = matchingRecs[0];
            if (!rec.installedVersion) continue;

            const isDirect = matchingRecs.some((r) => r.isDirect);
            const allScopes = matchingRecs.flatMap((r) => r.scopes);
            const hasProdScope = allScopes.includes('prod');
            const isDevOnly = !hasProdScope && allScopes.includes('dev');
            const isOptionalOnly = !hasProdScope && !isDevOnly && allScopes.includes('optional');
            const isPeerOnly = !hasProdScope && !isDevOnly && !isOptionalOnly && allScopes.includes('peer');
            const dependencyScope = isDevOnly
              ? 'dev'
              : isOptionalOnly
                ? 'optional'
                : isPeerOnly
                  ? 'peer'
                  : 'prod';
            const allIntroducedBy = Array.from(
              new Set(matchingRecs.flatMap((r) => r.introducedBy))
            ).sort();
            const targetPkgId = `${rec.name}@${rec.installedVersion}`;
            const dependencyPaths = isDirect
              ? [[targetPkgId]]
              : computeDependencyPaths(graph.edges, graph.records, allIntroducedBy, targetPkgId);
            const fallbackPaths =
              dependencyPaths.length > 0
                ? dependencyPaths
                : allIntroducedBy.length > 0
                  ? allIntroducedBy.map((intro) => [intro, targetPkgId])
                  : [[targetPkgId]];

            // Deduplicate advisories by canonical ID
            const seenAdvIds = new Set<string>();
            for (const adv of advisories) {
              if (seenAdvIds.has(adv.id)) continue;
              seenAdvIds.add(adv.id);

              const evalRes = isVersionAffectedByAdvisory(rec.ecosystem, rec.installedVersion, adv);
              if (evalRes.diagnostic) {
                diagnostics.push({
                  level: 'warning',
                  code: 'RANGE_EVAL_DIAGNOSTIC',
                  file: relManifest,
                  message: `${adv.id} (${rec.name}@${rec.installedVersion}): ${evalRes.diagnostic}`,
                });
              }
              if (!evalRes.affected) continue;

              const severity: Severity = adv.severity?.normalizedSeverity ?? 'medium';
              const vulnRuleId = mapSeverityToVulnRuleId(severity);
              const vulnRule = DEPENDENCY_RULE_MAP.get(vulnRuleId)!;
              const targetFile = resolution.isSharedWorkspaceLockfile
                ? manifestPath
                : (parsedLockfile?.filePath ?? manifestPath);

              const parentPkg = allIntroducedBy[0] ?? null;
              const remediationType =
                evalRes.fixedVersions.length === 0
                  ? 'no_fix_available'
                  : isDirect
                    ? 'direct_upgrade'
                    : allIntroducedBy.length > 0
                      ? 'parent_upgrade'
                      : 'npm_update';

              const remediationMsg =
                remediationType === 'direct_upgrade'
                  ? `Upgrade direct dependency ${rec.name} from ${rec.installedVersion} to ${evalRes.fixedVersions[0]}.`
                  : remediationType === 'parent_upgrade'
                    ? `Upgrade parent package (${allIntroducedBy.join(' / ')}) or verify compatibility before overriding ${rec.name} to ${evalRes.fixedVersions[0]}.`
                    : remediationType === 'npm_update'
                      ? `Run npm update or upgrade ${rec.name} to ${evalRes.fixedVersions[0]}.`
                      : `No verified patched version available yet for ${adv.id}; monitor upstream or apply compensating controls.`;

              const pathSummary = fallbackPaths.map((p) => p.join(' -> ')).join(' | ');

              emitFinding({
                ruleId: vulnRule.id,
                scanner: 'dependencies',
                title: `${adv.id}: ${rec.name}@${rec.installedVersion}`,
                description: adv.summary,
                severity,
                confidence: adv.severity?.normalizedSeverity ? 'high' : 'medium',
                location: { file: targetFile, startLine: 1 },
                evidence: `${pathSummary} (${evalRes.matchedRange ?? 'affected'})`,
                remediation: remediationMsg,
                references: adv.references,
                fingerprintDiscriminator: `vuln:${rec.name}:${rec.installedVersion}:${adv.id}`,
                metadata: {
                  packageName: rec.name,
                  installedVersion: rec.installedVersion,
                  ecosystem: rec.ecosystem,
                  advisoryId: adv.id,
                  aliases: adv.aliases,
                  isDirect,
                  parentPackage: parentPkg,
                  introducedBy: allIntroducedBy,
                  dependencyPaths: fallbackPaths,
                  affectedRange: evalRes.matchedRange,
                  fixedVersions: evalRes.fixedVersions,
                  remediationType,
                  isDev: isDevOnly,
                  isOptional: isOptionalOnly,
                  isPeer: isPeerOnly,
                  dependencyScope,
                  manifestPath: relManifest,
                  lockfilePath: parsedLockfile?.relPath,
                  rootCauseKey: `dep:${rec.name}@${rec.installedVersion}:${adv.id}`,
                  groupKey: `${adv.id}::${targetPkgId}`,
                },
              });

              // DEP-005: Vulnerable transitive dependency
              if (!isDirect && allIntroducedBy.length > 0) {
                const dep005 = DEPENDENCY_RULE_MAP.get('DEP-005')!;
                rawFindings.push({
                  ruleId: dep005.id,
                  scanner: 'dependencies',
                  title: `Vulnerable transitive dependency: ${rec.name}@${rec.installedVersion}`,
                  description: `${adv.id} affects transitive dependency ${rec.name}@${rec.installedVersion}, introduced via ${allIntroducedBy.join(', ')}.`,
                  severity,
                  confidence: 'high',
                  location: { file: targetFile, startLine: 1 },
                  evidence: pathSummary,
                  remediation: `Upgrade ${allIntroducedBy.join(' / ')} or override ${rec.name} to a patched version.`,
                  references: adv.references,
                  fingerprintDiscriminator: `transitive:${rec.name}:${rec.installedVersion}:${adv.id}`,
                  metadata: {
                    packageName: rec.name,
                    installedVersion: rec.installedVersion,
                    advisoryId: adv.id,
                    introducedBy: allIntroducedBy,
                    dependencyPaths: fallbackPaths,
                    isDev: isDevOnly,
                    isOptional: isOptionalOnly,
                    isPeer: isPeerOnly,
                    dependencyScope,
                    rootCauseKey: `dep:${rec.name}@${rec.installedVersion}:${adv.id}`,
                    groupKey: `${adv.id}::${targetPkgId}`,
                  },
                });
              }

              // DEP-006: Available security fix
              if (evalRes.fixedVersions.length > 0) {
                const dep006 = DEPENDENCY_RULE_MAP.get('DEP-006')!;
                rawFindings.push({
                  ruleId: dep006.id,
                  scanner: 'dependencies',
                  title: `Security fix available for ${rec.name}@${rec.installedVersion}`,
                  description: `${adv.id} is fixed in ${rec.name} ${evalRes.fixedVersions.join(', ')}.`,
                  severity: dep006.defaultSeverity,
                  confidence: 'high',
                  location: { file: targetFile, startLine: 1 },
                  remediation: `Upgrade ${rec.name} to ${evalRes.fixedVersions[0]}.`,
                  fingerprintDiscriminator: `fix:${rec.name}:${rec.installedVersion}:${adv.id}`,
                  metadata: {
                    packageName: rec.name,
                    installedVersion: rec.installedVersion,
                    advisoryId: adv.id,
                    fixedVersions: evalRes.fixedVersions,
                    introducedBy: allIntroducedBy,
                    dependencyPaths: fallbackPaths,
                    isDev: isDevOnly,
                    isOptional: isOptionalOnly,
                    isPeer: isPeerOnly,
                    dependencyScope,
                    rootCauseKey: `dep:${rec.name}@${rec.installedVersion}:${adv.id}`,
                    groupKey: `${adv.id}::${targetPkgId}`,
                  },
                });
              }

              // DEP-011: Advisory explicitly states package is unmaintained / end-of-life
              if (/\b(?:unmaintained|end-of-life|abandoned)\b/i.test(`${adv.summary} ${adv.details ?? ''}`)) {
                const dep011 = DEPENDENCY_RULE_MAP.get('DEP-011')!;
                rawFindings.push({
                  ruleId: dep011.id,
                  scanner: 'dependencies',
                  title: `Unmaintained package advisory: ${rec.name}`,
                  description: `Advisory ${adv.id} indicates ${rec.name} is unmaintained or end-of-life.`,
                  severity: dep011.defaultSeverity,
                  confidence: 'medium',
                  location: { file: targetFile, startLine: 1 },
                  remediation: dep011.remediation,
                  fingerprintDiscriminator: `unmaintained:${rec.name}:${adv.id}`,
                  metadata: { packageName: rec.name, advisoryId: adv.id },
                });
              }
            }
          }
        }
      }
    }

    return {
      findings: rawFindings,
      diagnostics,
      partial,
    };
  }
}
