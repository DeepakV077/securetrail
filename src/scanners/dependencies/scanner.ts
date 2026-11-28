// src/scanners/dependencies/scanner.ts
// DependencyScanner implementing the unified Scanner contract.
// Reuses Stage 2 parsers/graph and Stage 3 OSV provider, range matching, and cache.

import * as path from 'path';
import { ScanContext, Scanner, ScannerDiagnostic, ScannerOutput } from '../../core/engine/scanContext';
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

function mapSeverityToVulnRuleId(severity: Severity): string {
  switch (severity) {
    case 'critical': return 'DEP-001';
    case 'high':     return 'DEP-002';
    case 'medium':   return 'DEP-003';
    default:         return 'DEP-004';
  }
}

export class DependencyScanner implements Scanner {
  public readonly id = 'dependencies' as const;
  public readonly name = 'Dependency Vulnerability Scanner';
  public readonly version = '1.2.0';
  public readonly supportedExtensions: readonly string[] = [];

  constructor(
    private readonly defaultConfig: DependencyScannerConfig = {},
    private readonly injectedProvider?: VulnerabilityProvider
  ) {}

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
    const lookupProvider =
      this.injectedProvider ??
      new OsvProvider({
        cache: new VulnerabilityCache({ ttlMs: cfg.cacheTtlMs }),
      });

    for (const manifestPath of manifestFiles) {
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
      rawFindings.push(...licenseRes.findings);
      if (licenseRes.missingLicenseMetadata) {
        diagnostics.push({
          level: 'info',
          code: 'LICENSE_METADATA_MISSING',
          file: relManifest,
          message: `License metadata missing in ${relManifest}; skipped license policy check.`,
        });
      }

      // Find sibling lockfile (npm > pnpm > yarn)
      const dir = path.dirname(manifestPath);
      const lockCandidates: Array<{ name: string; pm: 'npm' | 'pnpm' | 'yarn' }> = [
        { name: 'package-lock.json', pm: 'npm' },
        { name: 'pnpm-lock.yaml', pm: 'pnpm' },
        { name: 'yarn.lock', pm: 'yarn' },
      ];

      let parsedLockfile: ParsedLockfile | undefined;
      for (const cand of lockCandidates) {
        const candPath = path.join(dir, cand.name);
        if (!files.some((f) => path.resolve(f) === path.resolve(candPath))) continue;

        const lockRead = readFileSafe(candPath, context.projectRoot, Math.max(context.config.maxFileSizeBytes, 5 * 1024 * 1024));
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
          continue;
        }

        const relLock = normalizeRelativePath(context.projectRoot, candPath);
        if (cand.pm === 'npm') parsedLockfile = parsePackageLock(lockRead.content, candPath, relLock);
        else if (cand.pm === 'pnpm') parsedLockfile = parsePnpmLock(lockRead.content, candPath, relLock);
        else parsedLockfile = parseYarnLock(lockRead.content, candPath, relLock);
        break;
      }

      // DEP-007: Manifest without lockfile
      if (!parsedLockfile) {
        const rule = DEPENDENCY_RULE_MAP.get('DEP-007')!;
        rawFindings.push({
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
      } else if (parsedLockfile.malformed || parsedLockfile.unsupported) {
        // DEP-008: Malformed or unsupported lockfile
        const rule = DEPENDENCY_RULE_MAP.get('DEP-008')!;
        partial = true;
        rawFindings.push({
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

      const graph = buildDependencyGraph(manifest, parsedLockfile, cfg);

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
              const targetFile = parsedLockfile?.filePath ?? manifestPath;

              rawFindings.push({
                ruleId: vulnRule.id,
                scanner: 'dependencies',
                title: `${adv.id}: ${rec.name}@${rec.installedVersion}`,
                description: adv.summary,
                severity,
                confidence: adv.severity?.normalizedSeverity ? 'high' : 'medium',
                location: { file: targetFile, startLine: 1 },
                evidence: `${rec.name}@${rec.installedVersion} (${evalRes.matchedRange ?? 'affected'})`,
                remediation:
                  evalRes.fixedVersions.length > 0
                    ? `Upgrade ${rec.name} to ${evalRes.fixedVersions.join(' or ')}.`
                    : vulnRule.remediation,
                references: adv.references,
                fingerprintDiscriminator: `vuln:${rec.name}:${rec.installedVersion}:${adv.id}`,
                metadata: {
                  packageName: rec.name,
                  installedVersion: rec.installedVersion,
                  advisoryId: adv.id,
                  aliases: adv.aliases,
                  isDirect: rec.isDirect,
                  introducedBy: rec.introducedBy,
                  affectedRange: evalRes.matchedRange,
                  fixedVersions: evalRes.fixedVersions,
                },
              });

              // DEP-005: Vulnerable transitive dependency
              if (!rec.isDirect && rec.introducedBy.length > 0) {
                const dep005 = DEPENDENCY_RULE_MAP.get('DEP-005')!;
                rawFindings.push({
                  ruleId: dep005.id,
                  scanner: 'dependencies',
                  title: `Vulnerable transitive dependency: ${rec.name}@${rec.installedVersion}`,
                  description: `${adv.id} affects transitive dependency ${rec.name}@${rec.installedVersion}, introduced via ${rec.introducedBy.join(', ')}.`,
                  severity,
                  confidence: 'high',
                  location: { file: targetFile, startLine: 1 },
                  evidence: `${rec.introducedBy.join(', ')} -> ${rec.name}@${rec.installedVersion}`,
                  remediation: `Upgrade ${rec.introducedBy.join(' / ')} or override ${rec.name} to a patched version.`,
                  references: adv.references,
                  fingerprintDiscriminator: `transitive:${rec.name}:${rec.installedVersion}:${adv.id}`,
                  metadata: {
                    packageName: rec.name,
                    installedVersion: rec.installedVersion,
                    advisoryId: adv.id,
                    introducedBy: rec.introducedBy,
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
