// src/reporting/reporters/sarif/ruleRegistry.ts
// Aggregates M2-M5 rule definitions into deduplicated SARIF 2.1.0 reportingDescriptors.

import { RuleMetadata } from '../../../core/rules/ruleMetadata';
import { toDependencyRuleMetadataList } from '../../../scanners/dependencies/rules/dependencyRules';
import { toEnvironmentRuleMetadataList } from '../../../scanners/environment/rules/environmentRules';
import { toSastRuleMetadataList } from '../../../scanners/sast/rules/sastRules';
import { toRuleMetadataList as toSecretRuleMetadataList } from '../../../scanners/secrets/rules/secretRules';
import { NormalizedFinding } from '../../types';
import { sanitizeReportText } from '../../utils/redactionGuard';

export interface SarifReportingDescriptor {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: {
    tags: string[];
    scanner: string;
    securetrailSeverity: string;
  };
}

function mapSeverityToSarifLevel(severity: string): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function buildUnifiedRuleMetadataMap(): Map<string, RuleMetadata> {
  const map = new Map<string, RuleMetadata>();
  const all: RuleMetadata[] = [
    ...toSecretRuleMetadataList(),
    ...toEnvironmentRuleMetadataList(),
    ...toDependencyRuleMetadataList(),
    ...toSastRuleMetadataList(),
  ];
  for (const r of all) {
    map.set(r.id, r);
  }
  return map;
}

export function buildSarifRules(
  findings: readonly NormalizedFinding[],
  metadataMap = buildUnifiedRuleMetadataMap()
): SarifReportingDescriptor[] {
  const byRuleId = new Map<string, SarifReportingDescriptor>();

  for (const f of findings) {
    if (byRuleId.has(f.ruleId)) continue;
    const meta = metadataMap.get(f.ruleId);

    if (meta) {
      byRuleId.set(f.ruleId, {
        id: meta.id,
        name: meta.name,
        shortDescription: { text: sanitizeReportText(meta.shortDescription, 240) },
        fullDescription: { text: sanitizeReportText(meta.fullDescription, 1000) },
        help: { text: sanitizeReportText(meta.remediation, 1000) },
        defaultConfiguration: { level: mapSeverityToSarifLevel(meta.defaultSeverity) },
        properties: {
          tags: [...meta.tags],
          scanner: meta.scanner,
          securetrailSeverity: meta.defaultSeverity,
        },
      });
    } else {
      byRuleId.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleId,
        shortDescription: { text: sanitizeReportText(f.title, 240) },
        fullDescription: { text: sanitizeReportText(f.description, 1000) },
        help: { text: sanitizeReportText(f.remediation, 1000) },
        defaultConfiguration: { level: mapSeverityToSarifLevel(f.severity) },
        properties: {
          tags: [f.scanner],
          scanner: f.scanner,
          securetrailSeverity: f.severity,
        },
      });
    }
  }

  return Array.from(byRuleId.values()).sort((a, b) => a.id.localeCompare(b.id));
}
