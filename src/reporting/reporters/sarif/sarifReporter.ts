// src/reporting/reporters/sarif/sarifReporter.ts
// Standards-compliant SARIF 2.1.0 reporter consuming NormalizedReport.

import { Severity } from '../../../core/findings/finding';
import { NormalizedReport } from '../../types';
import { toSarifUri } from '../../utils/pathNormalizer';
import { sanitizeReportText } from '../../utils/redactionGuard';
import { buildSarifRules, SarifReportingDescriptor } from './ruleRegistry';

export const SARIF_210_SCHEMA =
  'https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json';
export const SECURETRAIL_INFO_URI = 'https://github.com/DeepakV077/securetrail';

export interface SarifRegion {
  startLine: number;
  endLine?: number;
  startColumn?: number;
  endColumn?: number;
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: {
        uri: string;
        uriBaseId: '%SRCROOT%';
      };
      region: SarifRegion;
    };
  }>;
  partialFingerprints: Record<string, string>;
  properties: Record<string, unknown>;
}

export interface SarifLog210 {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifReportingDescriptor[];
      };
    };
    invocations: Array<{
      executionSuccessful: boolean;
      toolExecutionNotifications?: Array<{
        level: 'error' | 'warning' | 'note';
        message: { text: string };
      }>;
    }>;
    artifacts: Array<{
      location: {
        uri: string;
        uriBaseId: '%SRCROOT%';
      };
    }>;
    results: SarifResult[];
  }>;
}

function mapSeverityToLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function buildSarifReportObject(report: NormalizedReport): SarifLog210 {
  const rules = buildSarifRules(report.findings);

  const assessedMap = new Map(
    (report.riskAssessment?.assessedFindings ?? []).map((a) => [a.fingerprint, a])
  );
  const correlationsByFp = new Map<string, string[]>();
  const chainsByFp = new Map<string, string[]>();

  if (report.riskAssessment) {
    for (const c of report.riskAssessment.correlations) {
      for (const fp of c.fingerprints) {
        correlationsByFp.set(fp, [...(correlationsByFp.get(fp) ?? []), c.id]);
      }
    }
    for (const ch of report.riskAssessment.attackChains) {
      for (const fp of ch.relatedFingerprints) {
        chainsByFp.set(fp, [...(chainsByFp.get(fp) ?? []), ch.id]);
      }
    }
  }

  const artifactUris = new Set<string>();
  const results: SarifResult[] = report.findings.map((f) => {
    const uri = toSarifUri(f.location.file || '.');
    artifactUris.add(uri);

    const region: SarifRegion = {
      startLine: Math.max(1, f.location.startLine),
    };
    if (f.location.endLine !== null && f.location.endLine >= region.startLine) {
      region.endLine = f.location.endLine;
    }
    if (f.location.startColumn !== null && f.location.startColumn >= 0) {
      region.startColumn = f.location.startColumn + 1; // SARIF is 1-based
    }
    if (f.location.endColumn !== null && f.location.endColumn >= 0) {
      region.endColumn = f.location.endColumn + 1;
    }

    const assessed = assessedMap.get(f.fingerprint);
    const corrIds = correlationsByFp.get(f.fingerprint) ?? [];
    const chainIds = chainsByFp.get(f.fingerprint) ?? [];

    const properties: Record<string, unknown> = {
      findingId: f.id,
      scanner: f.scanner,
      securetrailSeverity: f.severity,
      confidence: f.confidence,
      remediation: sanitizeReportText(f.remediation, 500),
      ...(f.redactedEvidence ? { redactedEvidence: sanitizeReportText(f.redactedEvidence, 240) } : {}),
    };

    if (assessed) {
      properties.riskScore = assessed.riskScore;
      properties.riskLevel = assessed.riskLevel;
      properties.priority = assessed.priority;
      properties.assetCriticality = assessed.assetClassification.category;
      properties.exploitabilityPoints = assessed.scoreBreakdown.exploitability.points;
      properties.impactPoints = assessed.scoreBreakdown.impact.points;
    }
    if (corrIds.length > 0) properties.correlationIds = [...corrIds].sort();
    if (chainIds.length > 0) properties.attackChainIds = [...chainIds].sort();

    return {
      ruleId: f.ruleId,
      level: mapSeverityToLevel(f.severity),
      message: {
        text: sanitizeReportText(`${f.title}: ${f.description}`, 1000),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
              uriBaseId: '%SRCROOT%',
            },
            region,
          },
        },
      ],
      partialFingerprints: {
        'securetrail/v1': f.fingerprint,
      },
      properties,
    };
  });

  const artifacts = Array.from(artifactUris)
    .sort()
    .map((uri) => ({
      location: {
        uri,
        uriBaseId: '%SRCROOT%' as const,
      },
    }));

  const notifications = report.diagnostics.map((d) => ({
    level: (d.level === 'info' ? 'note' : d.level) as 'error' | 'warning' | 'note',
    message: { text: sanitizeReportText(`[${d.code}] ${d.message}`, 500) },
  }));

  if (report.scan.coverage) {
    const cov = report.scan.coverage;
    if (
      cov.excludedFiles > 0 ||
      (cov.binaryFilesSkipped ?? 0) > 0 ||
      cov.generatedFilesSkipped > 0 ||
      cov.oversizedFilesSkipped > 0 ||
      cov.readFailures > 0 ||
      !cov.isComplete
    ) {
      notifications.push({
        level: cov.isComplete ? 'note' : 'warning',
        message: {
          text: `Coverage summary: discovered=${cov.discoveredFiles} analyzed=${cov.analyzedFiles} excluded=${cov.excludedFiles} binarySkipped=${cov.binaryFilesSkipped ?? 0} generatedSkipped=${cov.generatedFilesSkipped} oversizedSkipped=${cov.oversizedFilesSkipped} readFailures=${cov.readFailures} complete=${cov.isComplete}`,
        },
      });
    }
  }

  return {
    $schema: SARIF_210_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: sanitizeReportText(report.tool.version, 64),
            informationUri: SECURETRAIL_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: !report.scan.hasFailures,
            ...(notifications.length > 0 ? { toolExecutionNotifications: notifications } : {}),
            ...(report.scan.coverage ? { properties: { coverage: report.scan.coverage } } : {}),
          },
        ],
        artifacts,
        results,
      },
    ],
  };
}

export function formatSarifReport(report: NormalizedReport): string {
  return JSON.stringify(buildSarifReportObject(report), null, 2);
}

/**
 * Standards-compliance structural validator for SARIF 2.1.0 documents.
 */
export function validateSarif210Structure(input: unknown): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { valid: false, errors: ['SARIF root must be an object'] };
  }
  const doc = input as Record<string, unknown>;
  if (doc.version !== '2.1.0') errors.push('SARIF version must be "2.1.0"');
  if (typeof doc.$schema !== 'string' || !doc.$schema.includes('sarif-schema-2.1.0')) {
    errors.push('SARIF $schema must reference sarif-schema-2.1.0');
  }
  if (!Array.isArray(doc.runs) || doc.runs.length === 0) {
    errors.push('SARIF runs must be a non-empty array');
    return { valid: false, errors };
  }

  const run = doc.runs[0] as Record<string, unknown>;
  const tool = run.tool as Record<string, unknown> | undefined;
  const driver = tool?.driver as Record<string, unknown> | undefined;
  if (!driver || typeof driver.name !== 'string') errors.push('tool.driver.name is required');
  if (!Array.isArray(driver?.rules)) errors.push('tool.driver.rules must be an array');
  if (!Array.isArray(run.results)) errors.push('run.results must be an array');

  const ruleIds = new Set<string>();
  if (Array.isArray(driver?.rules)) {
    for (const r of driver.rules as Array<Record<string, unknown>>) {
      if (typeof r.id !== 'string' || !r.id) errors.push('Each rule must have a non-empty string id');
      else if (ruleIds.has(r.id)) errors.push(`Duplicate rule id in driver.rules: ${r.id}`);
      else ruleIds.add(r.id);
    }
  }

  if (Array.isArray(run.results)) {
    for (const res of run.results as Array<Record<string, unknown>>) {
      if (typeof res.ruleId !== 'string' || !ruleIds.has(res.ruleId)) {
        errors.push(`Result references unknown ruleId: ${String(res.ruleId)}`);
      }
      if (!['error', 'warning', 'note', 'none'].includes(String(res.level))) {
        errors.push(`Invalid SARIF result level: ${String(res.level)}`);
      }
      if (!Array.isArray(res.locations) || res.locations.length === 0) {
        errors.push('Result must have at least one location');
      }
      if (!res.partialFingerprints || typeof res.partialFingerprints !== 'object') {
        errors.push('Result must include partialFingerprints');
      }
    }
  }

  return { valid: errors.length === 0, errors };
}
