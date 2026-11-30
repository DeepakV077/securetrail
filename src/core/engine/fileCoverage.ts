import * as path from 'path';

export type FileOutcome =
  | 'analyzed' | 'partial' | 'unsupported' | 'excluded'
  | 'failed' | 'timedOut' | 'cancelled' | 'skipped';

export interface FileOutcomeRecord {
  outcome: FileOutcome;
  reason?: string;
  eligible?: boolean;
}

export type FileOutcomes = ReadonlyMap<string, FileOutcomeRecord>;

const OUTCOME_BITS: Record<FileOutcome, number> = {
  analyzed: 1 << 0,
  partial: 1 << 1,
  unsupported: 1 << 2,
  excluded: 1 << 3,
  failed: 1 << 4,
  timedOut: 1 << 5,
  cancelled: 1 << 6,
  skipped: 1 << 7,
};
const ELIGIBLE_BIT = 1 << 8;

export function fileIdentity(root: string, file: string): string {
  return path.relative(root, path.resolve(root, file)).split(path.sep).join('/');
}

export function recordFileOutcome(
  outcomes: Map<string, FileOutcomeRecord>,
  root: string,
  file: string,
  outcome: FileOutcome,
  reason?: string
): void {
  outcomes.set(fileIdentity(root, file), { outcome, ...(reason ? { reason } : {}) });
}

/**
 * Count unique paths in each observed outcome. A path may have different
 * outcomes across scanners, and successful coverage never erases failures.
 */
export function summarizeFileOutcomes(sources: readonly FileOutcomes[]) {
  const files = new Map<string, number>();
  const counts: Record<FileOutcome, number> = {
    analyzed: 0, partial: 0, unsupported: 0, excluded: 0,
    failed: 0, timedOut: 0, cancelled: 0, skipped: 0,
  };
  let eligibleFiles = 0;
  for (const source of sources) {
    for (const [file, { outcome, eligible: isEligible }] of source) {
      const previous = files.get(file) ?? 0;
      const bit = OUTCOME_BITS[outcome];
      const eligible = isEligible ?? (outcome !== 'excluded' && outcome !== 'unsupported');
      if (!(previous & bit)) counts[outcome]++;
      if (eligible && !(previous & ELIGIBLE_BIT)) eligibleFiles++;
      files.set(file, previous | bit | (eligible ? ELIGIBLE_BIT : 0));
    }
  }
  return {
    observedFiles: files.size,
    eligibleFiles,
    analyzedFiles: counts.analyzed,
    partiallyAnalyzedFiles: counts.partial,
    unsupportedFiles: counts.unsupported,
    excludedFiles: counts.excluded,
    failedFiles: counts.failed,
    timedOutFiles: counts.timedOut,
    cancelledFiles: counts.cancelled,
    skippedFiles: counts.skipped,
  };
}
