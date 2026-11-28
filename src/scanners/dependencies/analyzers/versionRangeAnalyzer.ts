// src/scanners/dependencies/analyzers/versionRangeAnalyzer.ts
// Ecosystem-aware OSV affected-range evaluator (introduced, fixed, last_affected, limit).

import { DependencyEcosystem } from '../types';
import { AdvisoryRange, NormalizedAdvisory } from '../utils/advisoryNormalizer';
import { compareSemver, parseSemver } from '../utils/versionUtils';

export interface RangeEvaluationResult {
  affected: boolean;
  matchedRange?: string;
  fixedVersions: string[];
  diagnostic?: string;
}

function evaluateNpmSemverRange(
  version: string,
  range: AdvisoryRange
): { matched: boolean; rangeLabel?: string; fixedInRange: string[]; diagnostic?: string } {
  if (!parseSemver(version)) {
    return {
      matched: false,
      fixedInRange: [],
      diagnostic: `Invalid npm SemVer version "${version}"`,
    };
  }

  // OSV SEMVER events are ordered chronologically:
  // introduced opens an affected interval, fixed/last_affected/limit closes it.
  let inAffectedInterval = false;
  let lastIntroduced = '0';
  const fixedInRange: string[] = [];

  for (const ev of range.events) {
    if (ev.introduced !== undefined) {
      if (ev.introduced === '0') {
        inAffectedInterval = true;
        lastIntroduced = '0';
      } else {
        const cmp = compareSemver(version, ev.introduced);
        if (cmp === null) {
          return {
            matched: false,
            fixedInRange,
            diagnostic: `Unparseable introduced event "${ev.introduced}"`,
          };
        }
        if (cmp >= 0) {
          inAffectedInterval = true;
          lastIntroduced = ev.introduced;
        }
      }
    }

    if (ev.fixed !== undefined) {
      fixedInRange.push(ev.fixed);
      const cmp = compareSemver(version, ev.fixed);
      if (cmp === null) {
        return {
          matched: false,
          fixedInRange,
          diagnostic: `Unparseable fixed event "${ev.fixed}"`,
        };
      }
      if (inAffectedInterval && cmp >= 0) {
        inAffectedInterval = false;
      }
    }

    if (ev.lastAffected !== undefined) {
      const cmp = compareSemver(version, ev.lastAffected);
      if (cmp === null) {
        return {
          matched: false,
          fixedInRange,
          diagnostic: `Unparseable last_affected event "${ev.lastAffected}"`,
        };
      }
      if (inAffectedInterval && cmp > 0) {
        inAffectedInterval = false;
      }
    }

    if (ev.limit !== undefined) {
      const cmp = compareSemver(version, ev.limit);
      if (cmp === null) {
        return {
          matched: false,
          fixedInRange,
          diagnostic: `Unparseable limit event "${ev.limit}"`,
        };
      }
      if (inAffectedInterval && cmp >= 0) {
        inAffectedInterval = false;
      }
    }
  }

  if (inAffectedInterval) {
    const fixedLabel = fixedInRange.length > 0 ? ` <${fixedInRange[fixedInRange.length - 1]}` : '';
    return {
      matched: true,
      rangeLabel: `>=${lastIntroduced}${fixedLabel}`,
      fixedInRange,
    };
  }

  return { matched: false, fixedInRange };
}

export function isVersionAffectedByAdvisory(
  ecosystem: DependencyEcosystem,
  installedVersion: string,
  advisory: NormalizedAdvisory
): RangeEvaluationResult {
  // 1. Explicit affected versions list
  if (advisory.affectedVersions.includes(installedVersion)) {
    return {
      affected: true,
      matchedRange: `=${installedVersion}`,
      fixedVersions: advisory.fixedVersions,
    };
  }

  if (ecosystem !== 'npm') {
    return {
      affected: false,
      fixedVersions: [],
      diagnostic: `Version matching for ecosystem "${ecosystem}" is not yet implemented`,
    };
  }

  const diagnostics: string[] = [];
  const relevantFixed = new Set<string>();

  for (const range of advisory.affectedRanges) {
    if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') {
      diagnostics.push(`Skipped unsupported OSV range type "${range.type}"`);
      continue;
    }

    const res = evaluateNpmSemverRange(installedVersion, range);
    if (res.diagnostic) diagnostics.push(res.diagnostic);
    for (const f of res.fixedInRange) relevantFixed.add(f);

    if (res.matched) {
      return {
        affected: true,
        matchedRange: res.rangeLabel,
        fixedVersions: Array.from(relevantFixed),
      };
    }
  }

  return {
    affected: false,
    fixedVersions: advisory.fixedVersions,
    ...(diagnostics.length > 0 ? { diagnostic: diagnostics.join('; ') } : {}),
  };
}
