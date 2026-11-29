// src/risk/riskEngine.ts
// Resource-bounded Risk Assessment & Security Intelligence Engine.

import { CONFIDENCE_ORDER, Finding, SEVERITY_ORDER } from '../core/findings/finding';
import { sanitizeErrorMessage } from '../utils/redaction/redactor';
import { buildAttackChains } from './attackChains/chainBuilder';
import { classifyAsset } from './assets/assetClassifier';
import { assessExposure } from './assets/exposureAssessor';
import { correlateFindings } from './correlation/correlator';
import { assessSecurityPosture } from './posture/postureAssessor';
import { assignPriority, buildRemediationPlans } from './prioritization/prioritizer';
import { scoreFinding } from './scoring/riskScorer';
import {
  AssessedFinding,
  RemediationPriority,
  RiskAssessmentResult,
  RiskConfig,
  RiskDiagnostic,
  RiskEvidence,
  ScanCoverageInput,
} from './types';

const PRIORITY_RANK: Record<RemediationPriority, number> = {
  P0: 5,
  P1: 4,
  P2: 3,
  P3: 2,
  P4: 1,
};

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  enabled: false,
  scoring: {
    confidenceMultipliers: {
      high: 1.0,
      medium: 0.85,
      low: 0.65,
    },
  },
  analysis: {
    maxFindingsAnalyzed: 5000,
    maxAnalysisTimeMs: 10_000,
    maxCorrelationCandidates: 1000,
  },
  correlations: { enabled: true },
  attackChains: {
    enabled: true,
    maxGraphDepth: 4,
    maxChains: 50,
    maxGraphNodes: 1000,
    maxGraphEdges: 2000,
  },
  prioritization: { enabled: true },
  assetRules: [],
};

export class RiskEngine {
  assess(
    findings: readonly Finding[],
    overrides: Partial<RiskConfig> = {},
    scanCoverage?: ScanCoverageInput
  ): RiskAssessmentResult {
    const start = Date.now();
    const config: RiskConfig = {
      ...DEFAULT_RISK_CONFIG,
      ...overrides,
      scoring: {
        confidenceMultipliers: {
          ...DEFAULT_RISK_CONFIG.scoring.confidenceMultipliers,
          ...(overrides.scoring?.confidenceMultipliers ?? {}),
        },
      },
      analysis: {
        ...DEFAULT_RISK_CONFIG.analysis,
        ...(overrides.analysis ?? {}),
      },
      correlations: {
        ...DEFAULT_RISK_CONFIG.correlations,
        ...(overrides.correlations ?? {}),
      },
      attackChains: {
        ...DEFAULT_RISK_CONFIG.attackChains,
        ...(overrides.attackChains ?? {}),
      },
      prioritization: {
        ...DEFAULT_RISK_CONFIG.prioritization,
        ...(overrides.prioritization ?? {}),
      },
      assetRules: overrides.assetRules ?? DEFAULT_RISK_CONFIG.assetRules,
    };

    const diagnostics: RiskDiagnostic[] = [];
    let partial = false;
    let isScanComplete = true;

    if (scanCoverage) {
      const incompleteScanners = scanCoverage.scanners.filter(
        (s) =>
          s.status === 'failed' ||
          s.status === 'timedOut' ||
          s.status === 'cancelled' ||
          s.status === 'partial' ||
          (s.status === 'skipped' &&
            s.diagnostics?.some((d) => d.code === 'SCANNER_NOT_REGISTERED'))
      );
      const hasFileCoverageGaps = (scanCoverage.fileDiagnostics ?? []).some(
        (d) =>
          d.code === 'PERMISSION_DENIED' ||
          d.code === 'READ_ERROR' ||
          d.code === 'MAX_FILES_REACHED' ||
          d.code === 'FILE_TOO_LARGE'
      );

      if (scanCoverage.overallStatus !== 'success' || incompleteScanners.length > 0 || hasFileCoverageGaps) {
        isScanComplete = false;
        partial = true;
        const details = incompleteScanners.map((s) => `${s.scannerId}:${s.status}`).join(', ');
        diagnostics.push({
          level: 'warning',
          code: 'RISK_INCOMPLETE_SCAN_COVERAGE',
          message: details
            ? `Risk assessment is based on incomplete scan coverage (${details}). Unscanned targets may contain undetected issues.`
            : 'Risk assessment is based on incomplete file coverage; some files were unreadable or skipped.',
        });
      }
    }

    try {
      // Deterministic overflow selection: severity desc, confidence desc, fingerprint asc
      const sortedInput = [...findings].sort((a, b) => {
        const s = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
        if (s !== 0) return s;
        const c = CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence];
        if (c !== 0) return c;
        return a.fingerprint.localeCompare(b.fingerprint);
      });

      const limit = Math.max(1, config.analysis.maxFindingsAnalyzed);
      const selected = sortedInput.slice(0, limit);
      const overflow = sortedInput.slice(limit);
      const unassessedFingerprints = overflow.map((f) => f.fingerprint);

      if (overflow.length > 0) {
        partial = true;
        const unassessedCrit = overflow.filter((f) => f.severity === 'critical').length;
        diagnostics.push({
          level: 'warning',
          code: 'RISK_FINDING_LIMIT_EXCEEDED',
          message: `Assessed ${selected.length} of ${sortedInput.length} findings (${overflow.length} unassessed, including ${unassessedCrit} critical).`,
        });
      }

      const byFile = new Map<string, Finding[]>();
      for (const f of selected) {
        const list = byFile.get(f.location.file) ?? [];
        list.push(f);
        byFile.set(f.location.file, list);
      }

      // First pass: score, classify assets & exposure
      const prePriority: Array<Omit<AssessedFinding, 'priority' | 'priorityReason'>> = [];
      for (const f of selected) {
        if (Date.now() - start > config.analysis.maxAnalysisTimeMs) {
          partial = true;
          diagnostics.push({
            level: 'warning',
            code: 'RISK_ANALYSIS_TIMEOUT',
            message: `Risk assessment time budget (${config.analysis.maxAnalysisTimeMs}ms) reached.`,
          });
          break;
        }

        const fileFindings = byFile.get(f.location.file) ?? [f];
        const asset = classifyAsset(f, config.assetRules);
        const exposure = assessExposure(f, fileFindings);
        const { riskScore, riskLevel, breakdown } = scoreFinding(f, asset, exposure, config);

        const evidence: RiskEvidence[] = [
          ...breakdown.exploitability.evidence.map((summary) => ({
            kind: (breakdown.exploitability.isInferred ? 'inferred' : 'observed') as 'observed' | 'inferred',
            summary,
          })),
          ...asset.evidence.map((summary) => ({ kind: 'observed' as const, summary })),
        ];

        const reasons = [
          `Severity ${f.severity} (${breakdown.severity.points}/40)`,
          `Exploitability (${breakdown.exploitability.points}/25)`,
          `Impact (${breakdown.impact.points}/20)`,
          `Exposure ${exposure.classification} (${exposure.points}/8)`,
          `Asset ${asset.category} (${asset.points}/7)`,
          `Confidence ${f.confidence} (x${breakdown.confidenceMultiplier})`,
        ];

        prePriority.push({
          fingerprint: f.fingerprint,
          ruleId: f.ruleId,
          scanner: f.scanner,
          file: f.location.file,
          startLine: f.location.startLine,
          originalSeverity: f.severity,
          originalConfidence: f.confidence,
          riskScore,
          riskLevel,
          scoreBreakdown: breakdown,
          assetClassification: asset,
          exposureAssessment: exposure,
          evidence,
          reasons,
        });
      }

      // Track any findings skipped due to timeout
      if (prePriority.length < selected.length) {
        for (let i = prePriority.length; i < selected.length; i++) {
          unassessedFingerprints.push(selected[i].fingerprint);
        }
      }

      const tempAssessedMap = new Map<string, AssessedFinding>();
      for (const item of prePriority) {
        tempAssessedMap.set(item.fingerprint, {
          ...item,
          priority: 'P3',
          priorityReason: 'Pending prioritization',
        });
      }

      // Correlations
      const corrRes = config.correlations.enabled
        ? correlateFindings(selected.slice(0, prePriority.length), tempAssessedMap, config.analysis.maxCorrelationCandidates)
        : { correlations: [], truncated: false };
      if (corrRes.truncated) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'RISK_CORRELATION_TRUNCATED',
          message: `Correlation candidate pool capped at ${config.analysis.maxCorrelationCandidates}.`,
        });
      }

      // Attack chains
      const chainRes = config.attackChains.enabled
        ? buildAttackChains(selected.slice(0, prePriority.length), tempAssessedMap, config.attackChains)
        : {
          chains: [],
          budgetExceeded: false,
          graphStats: { nodeCount: 0, edgeCount: 0, chainCount: 0, truncated: false },
        };
      if (chainRes.budgetExceeded) {
        partial = true;
        diagnostics.push({
          level: 'warning',
          code: 'RISK_GRAPH_BUDGET_EXCEEDED',
          message: `Attack-chain graph construction reached configured budget (chains=${chainRes.chains.length}/${config.attackChains.maxChains}, nodes=${chainRes.graphStats.nodeCount}, maxNodes=${config.attackChains.maxGraphNodes}, edges=${chainRes.graphStats.edgeCount}, maxEdges=${config.attackChains.maxGraphEdges}).`,
        });
      }

      // Finalize P0-P4 priorities
      const assessedFindings: AssessedFinding[] = prePriority.map((item) => {
        const { priority, priorityReason } = config.prioritization.enabled
          ? assignPriority(item, chainRes.chains)
          : { priority: 'P3' as const, priorityReason: 'Prioritization disabled' };
        return { ...item, priority, priorityReason };
      });

      assessedFindings.sort(
        (a, b) =>
          PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority] ||
          b.riskScore - a.riskScore ||
          a.fingerprint.localeCompare(b.fingerprint)
      );

      const finalAssessedMap = new Map<string, AssessedFinding>(
        assessedFindings.map((a) => [a.fingerprint, a])
      );

      const remediationPlans = buildRemediationPlans(
        selected.slice(0, prePriority.length),
        finalAssessedMap,
        chainRes.chains
      );

      const isGraphTruncated = corrRes.truncated || chainRes.budgetExceeded;
      const posture = assessSecurityPosture(
        findings,
        assessedFindings,
        unassessedFingerprints,
        corrRes.correlations,
        chainRes.chains,
        remediationPlans,
        { isScanComplete, isGraphTruncated }
      );

      return {
        status: partial ? 'partial' : 'success',
        assessedFindings,
        unassessedFingerprints,
        correlations: corrRes.correlations,
        attackChains: chainRes.chains,
        remediationPlans,
        posture,
        diagnostics,
        graphStats: chainRes.graphStats,
        durationMs: Date.now() - start,
      };
    } catch (err) {
      const safeMsg = sanitizeErrorMessage(err);
      return {
        status: 'failed',
        assessedFindings: [],
        unassessedFingerprints: findings.map((f) => f.fingerprint),
        correlations: [],
        attackChains: [],
        remediationPlans: [],
        posture: assessSecurityPosture(
          findings,
          [],
          findings.map((f) => f.fingerprint),
          [],
          [],
          []
        ),
        diagnostics: [{ level: 'error', code: 'RISK_ENGINE_ERROR', message: safeMsg }],
        durationMs: Date.now() - start,
        error: safeMsg,
      };
    }
  }
}
