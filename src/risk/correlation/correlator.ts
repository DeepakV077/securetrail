// src/risk/correlation/correlator.ts
// Evidence-backed, deterministic finding correlation engine.
// Never correlates solely by severity or filename co-location.

import { Finding, SEVERITY_ORDER } from '../../core/findings/finding';
import { AssessedFinding, FindingCorrelation } from '../types';
import { buildDeterministicId } from '../utils/deterministicId';

export function correlateFindings(
  findings: readonly Finding[],
  assessedMap: Map<string, AssessedFinding>,
  maxCandidates = 1000
): { correlations: FindingCorrelation[]; truncated: boolean } {
  // Deterministic selection up to maxCandidates
  const sorted = [...findings].sort((a, b) => {
    const s = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    return s !== 0 ? s : a.fingerprint.localeCompare(b.fingerprint);
  });
  const truncated = sorted.length > maxCandidates;
  const pool = sorted.slice(0, maxCandidates);

  const correlations = new Map<string, FindingCorrelation>();

  const addCorrelation = (c: Omit<FindingCorrelation, 'id'>) => {
    const fps = Array.from(new Set(c.fingerprints)).sort();
    if (fps.length < 2 && c.type !== 'confirmed-dataflow') return;
    const id = buildDeterministicId('corr', [c.type, ...fps]);
    if (!correlations.has(id)) {
      correlations.set(id, { id, ...c, fingerprints: fps });
    }
  };

  // Group by file for targeted relationship checks
  const byFile = new Map<string, Finding[]>();
  for (const f of pool) {
    const list = byFile.get(f.location.file) ?? [];
    list.push(f);
    byFile.set(f.location.file, list);
  }

  for (const [file, fileFindings] of byFile.entries()) {
    const secrets = fileFindings.filter((f) => f.scanner === 'secrets');
    const envExposure = fileFindings.filter(
      (f) =>
        f.ruleId === 'ENV-001' ||
        f.ruleId === 'ENV-002' ||
        (f.ruleId === 'ENV-004' && f.metadata?.gitStatus !== 'ignored')
    );

    // 1. Credential-to-exposure correlation on the same file
    if (secrets.length > 0 && envExposure.length > 0) {
      addCorrelation({
        type: 'credential-exposure',
        fingerprints: [...secrets.map((s) => s.fingerprint), ...envExposure.map((e) => e.fingerprint)],
        confidence: envExposure.some((e) => e.ruleId === 'ENV-002') ? 'high' : 'medium',
        evidence: [
          `${secrets.length} secret finding(s) in ${file}`,
          `Exposure condition(s): ${envExposure.map((e) => e.ruleId).join(', ')}`,
        ],
        explanation: `Credentials detected in ${file} coincide with environment file exposure (${envExposure.map((e) => e.ruleId).join(', ')}).`,
      });
    }

    // 2. Same-file multiple independent high/critical weaknesses in auth/payment assets
    const highCriticalRaw = fileFindings.filter(
      (f) => f.severity === 'critical' || f.severity === 'high'
    );
    const seenRootCauses = new Set<string>();
    const highCritical = highCriticalRaw.filter((f) => {
      const rk = typeof f.metadata?.rootCauseKey === 'string' ? f.metadata.rootCauseKey : f.fingerprint;
      if (seenRootCauses.has(rk)) return false;
      seenRootCauses.add(rk);
      return true;
    });
    if (highCritical.length >= 2) {
      const firstAssessed = assessedMap.get(highCritical[0].fingerprint);
      const assetCat = firstAssessed?.assetClassification.category;
      if (assetCat === 'authentication' || assetCat === 'payment' || assetCat === 'database') {
        addCorrelation({
          type: 'same-file-multi-weakness',
          fingerprints: highCritical.map((f) => f.fingerprint),
          confidence: 'medium',
          evidence: [`${highCritical.length} high/critical findings in ${assetCat} module ${file}`],
          explanation: `Multiple high-severity weaknesses co-occur in sensitive ${assetCat} file ${file}.`,
        });
      }
    }
  }

  // 3. Public-config-to-code correlation (framework public env vars + client XSS/config)
  const publicEnv = pool.filter((f) => /^ENV-0(?:07|08|09|10|11|12)$/.test(f.ruleId));
  const clientXss = pool.filter((f) => f.ruleId === 'SAST-006' || f.ruleId === 'SAST-007');
  if (publicEnv.length > 0 && clientXss.length > 0) {
    addCorrelation({
      type: 'public-config-to-code',
      fingerprints: [...publicEnv.map((p) => p.fingerprint), ...clientXss.map((x) => x.fingerprint)],
      confidence: 'low',
      evidence: ['Public client-bundled env variables alongside client-side XSS sinks'],
      explanation: 'Client-exposed environment variables and DOM/React XSS sinks both increase browser-side exposure.',
    });
  }

  // 4. Dependency-to-application correlation (deduplicated per package + SAST rule)
  const depVulns = pool.filter((f) => f.scanner === 'dependencies' && /^DEP-00[1-4]$/.test(f.ruleId));
  const sastFindings = pool.filter((f) => f.scanner === 'sast');
  const seenDepAppPairs = new Set<string>();
  for (const dep of depVulns) {
    const pkgName = String(dep.metadata?.packageName ?? '').toLowerCase();
    const matchingSast = sastFindings.filter((s) => {
      if ((pkgName.includes('yaml') || pkgName.includes('serialize')) && s.ruleId === 'SAST-012') return true;
      if ((pkgName.includes('axios') || pkgName.includes('fetch') || pkgName.includes('got')) && s.ruleId === 'SAST-010') return true;
      if ((pkgName.includes('pg') || pkgName.includes('mysql') || pkgName.includes('sequelize') || pkgName.includes('knex')) && s.ruleId === 'SAST-001') return true;
      if ((pkgName.includes('mongo') || pkgName.includes('mongoose')) && s.ruleId === 'SAST-002') return true;
      return false;
    });
    if (matchingSast.length > 0) {
      const pairKey = `${pkgName}::${matchingSast.map((m) => m.fingerprint).sort().join(',')}`;
      if (seenDepAppPairs.has(pairKey)) continue;
      seenDepAppPairs.add(pairKey);
      addCorrelation({
        type: 'dependency-to-application',
        fingerprints: [dep.fingerprint, ...matchingSast.map((m) => m.fingerprint)],
        confidence: 'medium',
        evidence: [`Vulnerable package "${pkgName}" alongside matching SAST sink(s)`],
        explanation: `Vulnerable dependency "${pkgName}" shares an attack surface with application code findings (${matchingSast.map((m) => m.ruleId).join(', ')}).`,
      });
    }
  }

  // 5. Confirmed SAST dataflow correlations
  for (const s of sastFindings) {
    const pathArr = Array.isArray(s.metadata?.path) ? (s.metadata!.path as string[]) : null;
    if (pathArr && pathArr.length >= 2) {
      addCorrelation({
        type: 'confirmed-dataflow',
        fingerprints: [s.fingerprint],
        confidence: s.confidence,
        evidence: [`Source-to-sink path: ${pathArr.join(' -> ')}`],
        explanation: `Confirmed intra-file source-to-sink taint flow reaching ${String(s.metadata?.sink ?? s.ruleId)}.`,
      });
    }
  }

  // 6. Shared-root-cause: multiple distinct primary DEP advisories on the same package+version
  const primaryDepVulns = pool.filter((f) => f.scanner === 'dependencies' && /^DEP-00[1-4]$/.test(f.ruleId));
  const byPkgVer = new Map<string, Finding[]>();
  for (const dep of primaryDepVulns) {
    const pkg = String(dep.metadata?.packageName ?? '');
    const ver = String(dep.metadata?.installedVersion ?? '');
    if (!pkg || !ver) continue;
    const key = `${pkg}@${ver}`;
    const list = byPkgVer.get(key) ?? [];
    list.push(dep);
    byPkgVer.set(key, list);
  }
  for (const [pkgVer, list] of byPkgVer.entries()) {
    if (list.length >= 2) {
      addCorrelation({
        type: 'shared-root-cause',
        fingerprints: list.map((f) => f.fingerprint),
        confidence: 'high',
        evidence: [`${list.length} dependency findings share package ${pkgVer}`],
        explanation: `Multiple advisories/findings affect the same installed package instance ${pkgVer}.`,
      });
    }
  }

  const sortedCorrelations = Array.from(correlations.values()).sort((a, b) => a.id.localeCompare(b.id));
  return { correlations: sortedCorrelations, truncated };
}
