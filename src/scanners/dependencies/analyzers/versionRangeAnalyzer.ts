// src/scanners/dependencies/analyzers/versionRangeAnalyzer.ts
// Ecosystem-aware OSV affected-range evaluator (introduced, fixed, last_affected, limit).

import { DependencyEcosystem } from '../types';
import { AdvisoryRange, NormalizedAdvisory } from '../utils/advisoryNormalizer';
import {
  compareEcosystemVersions,
  compareSemver,
  isValidEcosystemVersion,
  parseSemver,
} from '../utils/versionUtils';

export interface RangeEvaluationResult {
  affected: boolean;
  matchedRange?: string;
  fixedVersions: string[];
  diagnostic?: string;
}

function evaluateEcosystemAffectedRange(
  ecosystem: DependencyEcosystem,
  version: string,
  range: AdvisoryRange
): { matched: boolean; rangeLabel?: string; fixedInRange: string[]; diagnostic?: string } {
  if (!isValidEcosystemVersion(ecosystem, version)) {
    return {
      matched: false,
      fixedInRange: [],
      diagnostic:
        ecosystem === 'npm'
          ? `Invalid npm SemVer version "${version}"`
          : `Invalid ${ecosystem} version "${version}"`,
    };
  }

  // OSV SEMVER/ECOSYSTEM events are ordered chronologically:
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
        const cmp = compareEcosystemVersions(ecosystem, version, ev.introduced);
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
      const cmp = compareEcosystemVersions(ecosystem, version, ev.fixed);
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
      const cmp = compareEcosystemVersions(ecosystem, version, ev.lastAffected);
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
      const cmp = compareEcosystemVersions(ecosystem, version, ev.limit);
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

function selectVerifiedUpgradeVersions(
  ecosystem: DependencyEcosystem,
  installedVersion: string,
  candidateFixes: readonly string[],
  affectedRanges: readonly AdvisoryRange[]
): string[] {
  const unique = Array.from(new Set(candidateFixes));

  const safeUpgrades = unique.filter((fix) => {
    const cmp = compareEcosystemVersions(ecosystem, fix, installedVersion);
    if (cmp !== 1) return false;
    // Verify candidate fix is not itself affected by any range in the advisory
    return !affectedRanges.some(
      (r) =>
        (r.type === 'SEMVER' || r.type === 'ECOSYSTEM') &&
        evaluateEcosystemAffectedRange(ecosystem, fix, r).matched
    );
  });

  if (ecosystem === 'npm') {
    const installedParsed = parseSemver(installedVersion);
    safeUpgrades.sort((a, b) => {
      const pa = parseSemver(a);
      const pb = parseSemver(b);
      if (installedParsed) {
        const aSameMajor = pa?.major === installedParsed.major ? 0 : 1;
        const bSameMajor = pb?.major === installedParsed.major ? 0 : 1;
        if (aSameMajor !== bSameMajor) return aSameMajor - bSameMajor;
        if (installedParsed.prerelease.length === 0) {
          const aPre = (pa?.prerelease.length ?? 0) > 0 ? 1 : 0;
          const bPre = (pb?.prerelease.length ?? 0) > 0 ? 1 : 0;
          if (aPre !== bPre) return aPre - bPre;
        }
      }
      return compareSemver(a, b) ?? 0;
    });
  } else {
    safeUpgrades.sort((a, b) => compareEcosystemVersions(ecosystem, a, b) ?? 0);
  }
  return safeUpgrades;
}

export function isVersionAffectedByAdvisory(
  ecosystem: DependencyEcosystem,
  installedVersion: string,
  advisory: NormalizedAdvisory
): RangeEvaluationResult {
  // 1. Explicit affected versions list
  if (advisory.affectedVersions.includes(installedVersion)) {
    const safeFixes = selectVerifiedUpgradeVersions(
      ecosystem,
      installedVersion,
      advisory.fixedVersions,
      advisory.affectedRanges
    );
    return {
      affected: true,
      matchedRange: `=${installedVersion}`,
      fixedVersions: safeFixes,
    };
  }

  const diagnostics: string[] = [];

  for (const range of advisory.affectedRanges) {
    if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') {
      diagnostics.push(`Skipped unsupported OSV range type "${range.type}"`);
      continue;
    }

    const res = evaluateEcosystemAffectedRange(ecosystem, installedVersion, range);
    if (res.diagnostic) diagnostics.push(res.diagnostic);

    if (res.matched) {
      // Only consider fixed versions from the matching range (and strictly > installedVersion)
      const safeFixes = selectVerifiedUpgradeVersions(
        ecosystem,
        installedVersion,
        res.fixedInRange,
        advisory.affectedRanges
      );
      return {
        affected: true,
        matchedRange: res.rangeLabel,
        fixedVersions: safeFixes,
      };
    }
  }

  return {
    affected: false,
    fixedVersions: [],
    ...(diagnostics.length > 0 ? { diagnostic: diagnostics.join('; ') } : {}),
  };
}
