// src/reporting/reporters/terminal/terminalReporter.ts
// Professional, deterministic, terminal-safe reporter consuming NormalizedReport.

import chalk from 'chalk';
import { ScannerCategory, Severity } from '../../../core/findings/finding';
import { RemediationPriority } from '../../../risk/types';
import { NormalizedFinding, NormalizedReport, ReportingOptions } from '../../types';
import { sanitizeReportText } from '../../utils/redactionGuard';

const DEFAULT_FINDING_DISPLAY_LIMIT = 25;
const DEFAULT_PLAN_DISPLAY_LIMIT = 5;
const DEFAULT_DIAG_DISPLAY_LIMIT = 10;

const PRIORITY_RANK: Record<RemediationPriority, number> = {
  P0: 5,
  P1: 4,
  P2: 3,
  P3: 2,
  P4: 1,
};

function shouldUseColor(options?: Partial<ReportingOptions>): boolean {
  if (options?.noColor) return false;
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '') return false;
  if (process.env.FORCE_COLOR === '0') return false;
  return Boolean(process.stdout.isTTY);
}

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatTerminalReport(
  report: NormalizedReport,
  options: Partial<ReportingOptions> = {}
): string {
  const useColor = shouldUseColor(options);
  const c = new chalk.Instance({ level: useColor ? 2 : 0 });
  const verbose = Boolean(options.verbose);
  const lines: string[] = [];

  const termWidth =
    typeof process.stdout.columns === 'number' && process.stdout.columns >= 40
      ? Math.min(76, process.stdout.columns - 2)
      : 54;
  const hr = '-'.repeat(termWidth);
  const eq = '='.repeat(termWidth);

  const sevColor = (sev: Severity, text: string): string => {
    switch (sev) {
      case 'critical': return c.red.bold(text);
      case 'high':     return c.red(text);
      case 'medium':   return c.yellow(text);
      case 'low':      return c.blue(text);
      case 'info':     return c.dim(text);
    }
  };

  // A. Header
  lines.push('');
  lines.push(c.bold.cyan(eq));
  lines.push(c.bold.cyan(`  SECURETRAIL v${sanitizeReportText(report.tool.version, 32)} — SECURITY SCAN REPORT`));
  lines.push(c.bold.cyan(eq));
  lines.push(`Target:    ${sanitizeReportText(report.scan.target, 200)}`);
  const statusLabel =
    report.scan.status === 'success'
      ? c.green('COMPLETED')
      : report.scan.status === 'partial'
        ? c.yellow('PARTIAL')
        : c.red('FAILED');
  lines.push(`Status:    ${statusLabel}`);
  if (report.scan.hasFailures || report.scan.status !== 'success') {
    lines.push(
      `Coverage:  ${c.yellow('INCOMPLETE')} ${c.dim('(some scanners failed, timed out, or external intelligence was unavailable)')}`
    );
  }
  lines.push(`Timestamp: ${sanitizeReportText(report.scan.timestamp, 64)}`);
  lines.push(`Duration:  ${formatDuration(report.scan.durationMs)}`);
  if (report.scan.coverage) {
    const cov = report.scan.coverage;
    const extra: string[] = [];
    if (cov.timedOutFiles) extra.push(`timedOut=${cov.timedOutFiles}`);
    if (cov.cancelledFiles) extra.push(`cancelled=${cov.cancelledFiles}`);
    lines.push(
      `Files:     discovered=${cov.discoveredFiles} analyzed=${cov.analyzedFiles} excluded=${cov.excludedFiles} binarySkipped=${cov.binaryFilesSkipped ?? 0} generatedSkipped=${cov.generatedFilesSkipped} oversizedSkipped=${cov.oversizedFilesSkipped} unsupported=${cov.unsupportedFiles ?? 0} readFailures=${cov.readFailures}${extra.length ? ' ' + extra.join(' ') : ''}`
    );
  }
  lines.push(`Risk Mode: ${report.riskAssessment ? c.magenta('ENABLED') : c.dim('DISABLED')}`);
  lines.push('');

  // B. Scan & Finding Summary
  lines.push(c.bold('FINDING SUMMARY'));
  lines.push(hr);
  const sevs: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  for (const s of sevs) {
    const count = report.summary.bySeverity[s];
    lines.push(`${sevColor(s, s.toUpperCase().padEnd(12))} ${count}`);
  }
  lines.push(hr);
  lines.push(`${c.bold('TOTAL'.padEnd(12))} ${report.summary.totalFindings}`);
  lines.push('');

  // By Scanner & Execution Status
  if (report.scan.scanners.length > 0) {
    lines.push(c.bold('SCANNERS'));
    lines.push(hr);
    for (const sc of report.scan.scanners) {
      const scStatus =
        sc.status === 'success'
          ? c.green(sc.status.toUpperCase())
          : sc.status === 'partial'
            ? c.yellow(sc.status.toUpperCase())
            : sc.status === 'timedOut'
              ? c.red('TIMED_OUT')
              : sc.status === 'cancelled'
                ? c.yellow('CANCELLED')
                : sc.status === 'skipped'
                  ? c.dim(sc.status.toUpperCase())
                  : c.red(sc.status.toUpperCase());
      const count = report.summary.byScanner[sc.scannerId as ScannerCategory] ?? sc.findingsCount;
      lines.push(
        `  ${sc.scannerId.padEnd(14)} ${scStatus.padEnd(10)} findings=${count} (${formatDuration(sc.durationMs)})`
      );
      if (sc.error) {
        lines.push(c.red(`    Error: ${sanitizeReportText(sc.error, 200)}`));
      }
    }
    lines.push('');
  }

  // C. Risk Intelligence & Posture (only when enabled)
  const assessedMap = new Map(
    (report.riskAssessment?.assessedFindings ?? []).map((a) => [a.fingerprint, a])
  );

  if (report.riskAssessment) {
    const ra = report.riskAssessment;
    lines.push(c.bold('RISK INTELLIGENCE'));
    lines.push(hr);
    lines.push(
      `Overall Posture: ${ra.posture.overallRiskScore}/100 (${ra.posture.overallRiskLevel.toUpperCase()})`
    );
    const completenessReasons: string[] = [];
    if (ra.posture.isScanComplete === false) completenessReasons.push('scan coverage incomplete');
    if (ra.posture.unassessedFindings > 0) {
      completenessReasons.push(`${ra.posture.unassessedFindings} unassessed, ${ra.posture.unassessedCriticalCount} critical`);
    }
    if (ra.posture.isGraphTruncated) completenessReasons.push('graph budget truncated');
    const completenessLabel = ra.posture.isComplete
      ? 'COMPLETE'
      : `PARTIAL (${completenessReasons.length > 0 ? completenessReasons.join('; ') : 'incomplete'})`;
    lines.push(`Completeness:    ${completenessLabel}`);
    lines.push(
      `Risk Levels:     Critical=${ra.posture.riskDistribution.critical} | High=${ra.posture.riskDistribution.high} | Medium=${ra.posture.riskDistribution.medium} | Low=${ra.posture.riskDistribution.low} | Info=${ra.posture.riskDistribution.info}`
    );
    lines.push(
      `Priorities:      P0=${ra.posture.priorityDistribution.P0} | P1=${ra.posture.priorityDistribution.P1} | P2=${ra.posture.priorityDistribution.P2} | P3=${ra.posture.priorityDistribution.P3} | P4=${ra.posture.priorityDistribution.P4}`
    );
    lines.push(
      `Correlations:    ${ra.correlations.length} | Attack Chains: ${ra.attackChains.length} | Remediation Plans: ${ra.remediationPlans.length}`
    );
    lines.push(c.dim(`Note: ${sanitizeReportText(ra.posture.disclaimer, 240)}`));
    lines.push('');
  }

  // D. Findings
  let displayFindings: readonly NormalizedFinding[] = report.findings;
  let filteredOutCount = 0;

  if (options.minPriority && report.riskAssessment) {
    const minRank = PRIORITY_RANK[options.minPriority] ?? 1;
    displayFindings = report.findings.filter((f) => {
      const assessed = assessedMap.get(f.fingerprint);
      if (!assessed) return true;
      return PRIORITY_RANK[assessed.priority] >= minRank;
    });
    filteredOutCount = report.findings.length - displayFindings.length;
  }

  if (displayFindings.length > 0) {
    lines.push(c.bold(`FINDINGS (${displayFindings.length})`));
    lines.push(hr);

    const limit = verbose ? displayFindings.length : DEFAULT_FINDING_DISPLAY_LIMIT;
    const shown = displayFindings.slice(0, limit);

    for (const f of shown) {
      const assessed = assessedMap.get(f.fingerprint);
      const sevBadge = sevColor(f.severity, `[${f.severity.toUpperCase()}]`);
      const riskTag = assessed ? ` [${assessed.priority} | Risk ${assessed.riskScore}/100]` : '';
      const loc = f.location.file
        ? `${sanitizeReportText(f.location.file, 160)}:${f.location.startLine}`
        : '<unknown>';

      lines.push(`${sevBadge} ${c.bold(sanitizeReportText(f.ruleId, 40))}${riskTag}`);
      lines.push(`  Title:      ${sanitizeReportText(f.title, 200)}`);
      lines.push(`  Location:   ${loc}`);
      lines.push(`  Scanner:    ${f.scanner} | Confidence: ${f.confidence.toUpperCase()}`);
      if (f.redactedEvidence) {
        lines.push(c.dim(`  Evidence:   ${sanitizeReportText(f.redactedEvidence, 180)}`));
      }
      if (verbose) {
        lines.push(c.dim(`  Fix:        ${sanitizeReportText(f.remediation, 240)}`));
      }
      lines.push('');
    }

    if (displayFindings.length > shown.length) {
      const hidden = displayFindings.length - shown.length;
      lines.push(
        c.yellow(`  ... ${hidden} more finding(s) hidden. Re-run with --verbose or --output json/sarif to view all.`)
      );
      lines.push('');
    }
  } else if (report.summary.totalFindings === 0) {
    lines.push(c.green.bold('No security findings detected.'));
    lines.push('');
  }

  if (filteredOutCount > 0) {
    lines.push(c.dim(`  (${filteredOutCount} lower-priority finding(s) hidden by --min-priority ${options.minPriority})`));
    lines.push('');
  }

  // Remediation Plans (if risk enabled)
  if (report.riskAssessment && report.riskAssessment.remediationPlans.length > 0) {
    const plans = report.riskAssessment.remediationPlans;
    const planLimit = verbose ? plans.length : DEFAULT_PLAN_DISPLAY_LIMIT;
    const shownPlans = plans.slice(0, planLimit);

    lines.push(c.bold('REMEDIATION PRIORITIES'));
    lines.push(hr);
    for (let i = 0; i < shownPlans.length; i++) {
      const p = shownPlans[i];
      lines.push(`  ${i + 1}. [${p.priority}] ${sanitizeReportText(p.rootCause, 200)} (${p.relatedFingerprints.length} finding(s))`);
      if (p.recommendedActions[0]) {
        lines.push(c.dim(`     Action: ${sanitizeReportText(p.recommendedActions[0], 200)}`));
      }
    }
    if (plans.length > shownPlans.length) {
      lines.push(c.dim(`  ... ${plans.length - shownPlans.length} additional remediation plan(s) omitted.`));
    }
    lines.push('');
  }

  // E. Diagnostics
  if (report.diagnostics.length > 0) {
    const diagLimit = verbose ? report.diagnostics.length : DEFAULT_DIAG_DISPLAY_LIMIT;
    const shownDiags = report.diagnostics.slice(0, diagLimit);

    lines.push(c.bold(`DIAGNOSTICS (${report.diagnostics.length})`));
    lines.push(hr);
    for (const d of shownDiags) {
      const filePart = d.file ? ` (${sanitizeReportText(d.file, 120)})` : '';
      lines.push(`  [${d.level.toUpperCase()}] ${sanitizeReportText(d.code, 48)}: ${sanitizeReportText(d.message, 200)}${filePart}`);
    }
    if (report.diagnostics.length > shownDiags.length) {
      lines.push(c.dim(`  ... ${report.diagnostics.length - shownDiags.length} more diagnostic(s) omitted.`));
    }
    lines.push('');
  }

  // F. Next Steps (actionable guidance when findings or incomplete coverage exist)
  const nextSteps: string[] = [];
  if (report.summary.totalFindings > 0 && !verbose) {
    nextSteps.push('Re-run with --verbose for full remediation details, or --format json / sarif for CI.');
  }
  if (report.scan.hasFailures || report.scan.status !== 'success') {
    nextSteps.push('Review DIAGNOSTICS above; use --fail-on-incomplete in CI to gate on incomplete coverage.');
  }
  if (nextSteps.length > 0) {
    lines.push(c.bold('NEXT STEPS'));
    lines.push(hr);
    for (const step of nextSteps) {
      lines.push(`  - ${step}`);
    }
    lines.push('');
  }

  // G. Footer
  lines.push(eq);
  lines.push(
    report.scan.status === 'success'
      ? 'SecureTrail | Security Analysis Complete'
      : `SecureTrail | Security Analysis Finished (${report.scan.status.toUpperCase()})`
  );
  lines.push(eq);

  return lines.join('\n');
}
