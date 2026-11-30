// src/scanners/dependencies/utils/advisoryNormalizer.ts
// Normalizes raw OSV advisory payloads into a strict, validated internal model.
// Never invents missing severity/CVSS scores and validates reference URLs.

import { Severity } from '../../../core/findings/finding';

function normalizePackageNameForCompare(name: string, ecosystem: string): string {
  const lower = name.trim().toLowerCase();
  if (ecosystem.toLowerCase() === 'pypi') {
    return lower.replace(/[-_.]+/g, '-');
  }
  return lower;
}

export interface AdvisoryRangeEvent {
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
  limit?: string;
}

export interface AdvisoryRange {
  type: 'SEMVER' | 'ECOSYSTEM' | 'GIT' | string;
  events: AdvisoryRangeEvent[];
}

export interface AdvisorySeverityInfo {
  type?: string;
  score?: string;
  normalizedSeverity?: Severity;
}

export interface NormalizedAdvisory {
  id: string;
  aliases: string[];
  summary: string;
  details?: string;
  ecosystem: string;
  packageName: string;
  affectedRanges: AdvisoryRange[];
  affectedVersions: string[];
  fixedVersions: string[];
  references: string[];
  severity?: AdvisorySeverityInfo;
  published?: string;
  modified?: string;
}

function isSafeHttpUrl(url: unknown): url is string {
  if (typeof url !== 'string') return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function mapStringSeverity(raw: unknown): Severity | undefined {
  if (typeof raw !== 'string') return undefined;
  const upper = raw.trim().toUpperCase();
  if (upper === 'CRITICAL') return 'critical';
  if (upper === 'HIGH') return 'high';
  if (upper === 'MEDIUM' || upper === 'MODERATE') return 'medium';
  if (upper === 'LOW') return 'low';
  if (upper === 'INFO' || upper === 'INFORMATIONAL') return 'info';
  return undefined;
}

function extractSeverity(raw: Record<string, unknown>): AdvisorySeverityInfo | undefined {
  // Prefer database_specific.severity if present (e.g., GHSA MODERATE/HIGH/CRITICAL)
  const dbSpec = raw.database_specific;
  let normalizedSeverity: Severity | undefined;
  if (dbSpec && typeof dbSpec === 'object' && !Array.isArray(dbSpec)) {
    normalizedSeverity = mapStringSeverity((dbSpec as Record<string, unknown>).severity);
  }

  let type: string | undefined;
  let score: string | undefined;
  if (Array.isArray(raw.severity) && raw.severity.length > 0) {
    const first = raw.severity[0];
    if (first && typeof first === 'object' && !Array.isArray(first)) {
      const sObj = first as Record<string, unknown>;
      if (typeof sObj.type === 'string') type = sObj.type;
      if (typeof sObj.score === 'string') score = sObj.score;
    }
  }

  if (!normalizedSeverity && !type && !score) {
    return undefined;
  }
  return {
    ...(type ? { type } : {}),
    ...(score ? { score } : {}),
    ...(normalizedSeverity ? { normalizedSeverity } : {}),
  };
}

export function normalizeOsvAdvisory(
  raw: unknown,
  targetEcosystem: string,
  targetPackage: string
): NormalizedAdvisory | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;

  if (typeof obj.id !== 'string' || !obj.id.trim()) return null;
  const id = obj.id.trim();

  const aliasSet = new Set<string>();
  if (Array.isArray(obj.aliases)) {
    for (const a of obj.aliases) {
      if (typeof a === 'string' && a.trim() && a.trim() !== id) {
        aliasSet.add(a.trim());
      }
    }
  }

  const references: string[] = [];
  if (Array.isArray(obj.references)) {
    for (const ref of obj.references) {
      if (ref && typeof ref === 'object' && isSafeHttpUrl((ref as Record<string, unknown>).url)) {
        references.push((ref as Record<string, unknown>).url as string);
      }
    }
  }

  const affectedRanges: AdvisoryRange[] = [];
  const affectedVersions: string[] = [];
  const fixedSet = new Set<string>();

  if (Array.isArray(obj.affected)) {
    for (const aff of obj.affected) {
      if (!aff || typeof aff !== 'object' || Array.isArray(aff)) continue;
      const affObj = aff as Record<string, unknown>;
      const pkg = affObj.package as Record<string, unknown> | undefined;
      if (pkg) {
        const pkgName = typeof pkg.name === 'string' ? pkg.name : '';
        const pkgEco = typeof pkg.ecosystem === 'string' ? pkg.ecosystem : '';
        if (pkgEco && pkgEco.toLowerCase() !== targetEcosystem.toLowerCase()) continue;
        if (
          pkgName &&
          normalizePackageNameForCompare(pkgName, targetEcosystem) !==
            normalizePackageNameForCompare(targetPackage, targetEcosystem)
        ) {
          continue;
        }
      }

      if (Array.isArray(affObj.versions)) {
        for (const v of affObj.versions) {
          if (typeof v === 'string' && v.trim()) affectedVersions.push(v.trim());
        }
      }

      if (Array.isArray(affObj.ranges)) {
        for (const r of affObj.ranges) {
          if (!r || typeof r !== 'object' || Array.isArray(r)) continue;
          const rObj = r as Record<string, unknown>;
          const type = typeof rObj.type === 'string' ? rObj.type : 'UNKNOWN';
          const events: AdvisoryRangeEvent[] = [];

          if (Array.isArray(rObj.events)) {
            for (const ev of rObj.events) {
              if (!ev || typeof ev !== 'object' || Array.isArray(ev)) continue;
              const evObj = ev as Record<string, unknown>;
              const parsedEv: AdvisoryRangeEvent = {};
              if (typeof evObj.introduced === 'string') parsedEv.introduced = evObj.introduced;
              if (typeof evObj.fixed === 'string') {
                parsedEv.fixed = evObj.fixed;
                fixedSet.add(evObj.fixed);
              }
              if (typeof evObj.last_affected === 'string') {
                parsedEv.lastAffected = evObj.last_affected;
              }
              if (typeof evObj.limit === 'string') parsedEv.limit = evObj.limit;

              if (Object.keys(parsedEv).length > 0) {
                events.push(parsedEv);
              }
            }
          }

          if (events.length > 0) {
            affectedRanges.push({ type, events });
          }
        }
      }
    }
  }

  const summary =
    typeof obj.summary === 'string' && obj.summary.trim()
      ? obj.summary.trim()
      : `Vulnerability ${id} affecting ${targetPackage}`;

  const severity = extractSeverity(obj);

  return {
    id,
    aliases: Array.from(aliasSet).sort(),
    summary,
    ...(typeof obj.details === 'string' ? { details: obj.details.slice(0, 1000) } : {}),
    ecosystem: targetEcosystem,
    packageName: targetPackage,
    affectedRanges,
    affectedVersions,
    fixedVersions: Array.from(fixedSet),
    references,
    ...(severity ? { severity } : {}),
    ...(typeof obj.published === 'string' ? { published: obj.published } : {}),
    ...(typeof obj.modified === 'string' ? { modified: obj.modified } : {}),
  };
}
