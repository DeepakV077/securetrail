// src/risk/attackChains/chainBuilder.ts
// Bounded, cycle-free attack-chain graph builder.
// Distinguishes confirmed-dataflow from inferred-relationship.
// Never constructs chains from co-location alone.

import { Confidence, Finding, SEVERITY_ORDER } from '../../core/findings/finding';
import {
  AssessedFinding,
  AttackChain,
  AttackChainStep,
  RemediationPriority,
  RiskGraphStats,
} from '../types';
import { buildDeterministicId } from '../utils/deterministicId';

const MAX_OUTGOING_EDGES_PER_NODE = 10;

export interface ChainBuildOptions {
  maxGraphDepth: number;
  maxChains: number;
  maxGraphNodes: number;
  maxGraphEdges: number;
}

interface ChainEdge {
  from: string;
  to: string;
  transitionType: 'confirmed-dataflow' | 'inferred-relationship';
  evidence: string;
}

function stageForFinding(f: Finding): string {
  if (f.ruleId === 'ENV-002' || f.ruleId === 'ENV-001') return 'Exposure';
  if (f.scanner === 'secrets') return 'Credential Access';
  if (f.ruleId === 'ENV-017' || f.ruleId === 'SAST-015' || f.ruleId === 'ENV-013') {
    return 'Security Control Bypass';
  }
  if (f.ruleId === 'SAST-003' || f.ruleId === 'SAST-004' || f.ruleId === 'SAST-012') {
    return 'Code Execution';
  }
  if (f.ruleId === 'SAST-001' || f.ruleId === 'SAST-002' || f.ruleId === 'SAST-010' || f.ruleId === 'SAST-011') {
    return 'Sensitive Data / SSRF';
  }
  if (f.ruleId === 'DEP-005') return 'Transitive Dependency Introduction';
  if (/^DEP-00[1-4]$/.test(f.ruleId)) return 'Vulnerable Package Execution';
  return 'Weakness';
}

export function buildAttackChains(
  findings: readonly Finding[],
  assessedMap: Map<string, AssessedFinding>,
  options: ChainBuildOptions
): { chains: AttackChain[]; budgetExceeded: boolean; graphStats: RiskGraphStats } {
  const byFp = new Map<string, Finding>();
  const sorted = [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const scoreDiff = (assessedMap.get(b.fingerprint)?.riskScore ?? 0) - (assessedMap.get(a.fingerprint)?.riskScore ?? 0);
    if (scoreDiff !== 0) return scoreDiff;
    return a.fingerprint.localeCompare(b.fingerprint);
  });
  const limitedNodes = sorted.slice(0, options.maxGraphNodes);
  let budgetExceeded = sorted.length > options.maxGraphNodes;

  for (const f of limitedNodes) byFp.set(f.fingerprint, f);

  const adj = new Map<string, ChainEdge[]>();
  let edgeCount = 0;

  const addEdge = (edge: ChainEdge) => {
    if (edgeCount >= options.maxGraphEdges) {
      budgetExceeded = true;
      return;
    }
    if (edge.from === edge.to) return;
    const list = adj.get(edge.from) ?? [];
    if (list.length >= MAX_OUTGOING_EDGES_PER_NODE) {
      budgetExceeded = true;
      return;
    }
    if (!list.some((e) => e.to === edge.to)) {
      list.push(edge);
      adj.set(edge.from, list);
      edgeCount++;
    }
  };

  // Rule 1: Git-tracked / unignored .env (ENV-002/001) -> Secret in same file -> Credential Compromise
  const byFile = new Map<string, Finding[]>();
  for (const f of limitedNodes) {
    const list = byFile.get(f.location.file) ?? [];
    list.push(f);
    byFile.set(f.location.file, list);
  }

  for (const fileFindings of byFile.values()) {
    const envExpose = fileFindings.filter((f) => f.ruleId === 'ENV-002' || f.ruleId === 'ENV-001');
    const secrets = fileFindings.filter((f) => f.scanner === 'secrets');
    for (const ex of envExpose) {
      for (const sec of secrets) {
        addEdge({
          from: ex.fingerprint,
          to: sec.fingerprint,
          transitionType: 'inferred-relationship',
          evidence: `${ex.ruleId} exposes file containing ${sec.ruleId}`,
        });
      }
    }
  }

  // Rule 2: Auth/TLS bypass (ENV-017, SAST-015, ENV-013) -> Confirmed SAST dataflow sink (SAST-001/003/004/010/011)
  const bypasses = limitedNodes.filter(
    (f) => f.ruleId === 'ENV-017' || f.ruleId === 'SAST-015' || f.ruleId === 'ENV-013'
  );
  const dataflowSinks = limitedNodes.filter(
    (f) =>
      f.scanner === 'sast' &&
      Array.isArray(f.metadata?.path) &&
      ['SAST-001', 'SAST-003', 'SAST-004', 'SAST-010', 'SAST-011'].includes(f.ruleId)
  );
  for (const bp of bypasses) {
    for (const sink of dataflowSinks) {
      const sameFile = bp.location.file === sink.location.file;
      const bpProj = bp.metadata?.projectRoot;
      const sinkProj = sink.metadata?.projectRoot;
      const sameWorkspaceScope =
        bpProj !== undefined && sinkProj !== undefined ? bpProj === sinkProj : true;
      if (sameFile || (bp.scanner === 'environment' && sameWorkspaceScope)) {
        addEdge({
          from: bp.fingerprint,
          to: sink.fingerprint,
          transitionType: sameFile ? 'confirmed-dataflow' : 'inferred-relationship',
          evidence: `Security control weakness (${bp.ruleId}) combined with taint flow to ${sink.ruleId}`,
        });
      }
    }
  }

  // Note: DEP-005 and DEP-001..004 on the same package@version represent the same underlying
  // vulnerability (canonical rootCauseKey), so they are NOT linked as independent attack stages.

  // Traverse bounded DAG with explicit cycle prevention
  const chains: AttackChain[] = [];
  const seenChainIds = new Set<string>();
  const startNodes = Array.from(adj.keys()).sort();

  const dfs = (current: string, pathSteps: AttackChainStep[], visited: Set<string>, depth: number) => {
    if (chains.length >= options.maxChains) {
      budgetExceeded = true;
      return;
    }

    const outgoing = adj.get(current) ?? [];
    if (outgoing.length === 0 || depth >= options.maxGraphDepth) {
      if (pathSteps.length >= 2) {
        const fps = pathSteps.map((s) => s.fingerprint);
        const id = buildDeterministicId('chain', fps);
        if (!seenChainIds.has(id)) {
          seenChainIds.add(id);
          const scores = fps.map((fp) => assessedMap.get(fp)?.riskScore ?? 50);
          const maxScore = Math.max(...scores);
          const hasConfirmed = pathSteps.some((s) => s.transitionType === 'confirmed-dataflow');
          const confidence: Confidence = hasConfirmed ? 'high' : 'medium';
          const priority: RemediationPriority = maxScore >= 85 ? 'P0' : maxScore >= 65 ? 'P1' : 'P2';
          const lastFinding = byFp.get(fps[fps.length - 1])!;

          chains.push({
            id,
            entryPoint: `${byFp.get(fps[0])!.ruleId} (${byFp.get(fps[0])!.location.file})`,
            steps: [...pathSteps],
            relatedFingerprints: fps,
            potentialImpact: `${stageForFinding(lastFinding)}: ${lastFinding.title}`,
            riskScore: Math.min(100, maxScore + 5),
            confidence,
            priority,
            evidence: pathSteps.slice(1).map((s) => s.evidence),
          });
        }
      }
      return;
    }

    const sortedEdges = [...outgoing].sort((a, b) => a.to.localeCompare(b.to));
    for (const edge of sortedEdges) {
      if (visited.has(edge.to)) {
        // Explicit cycle prevention
        continue;
      }
      const nextF = byFp.get(edge.to);
      if (!nextF) continue;

      visited.add(edge.to);
      pathSteps.push({
        fingerprint: nextF.fingerprint,
        ruleId: nextF.ruleId,
        stage: stageForFinding(nextF),
        transitionType: edge.transitionType,
        evidence: edge.evidence,
      });

      dfs(edge.to, pathSteps, visited, depth + 1);

      pathSteps.pop();
      visited.delete(edge.to);
    }
  };

  for (const startFp of startNodes) {
    if (chains.length >= options.maxChains) break;
    const startF = byFp.get(startFp);
    if (!startF) continue;

    const visited = new Set<string>([startFp]);
    const initialSteps: AttackChainStep[] = [
      {
        fingerprint: startF.fingerprint,
        ruleId: startF.ruleId,
        stage: stageForFinding(startF),
        transitionType: 'inferred-relationship',
        evidence: `Entry: ${startF.ruleId} in ${startF.location.file}`,
      },
    ];
    dfs(startFp, initialSteps, visited, 1);
  }

  chains.sort((a, b) => b.riskScore - a.riskScore || a.id.localeCompare(b.id));
  return {
    chains,
    budgetExceeded,
    graphStats: {
      nodeCount: limitedNodes.length,
      edgeCount,
      chainCount: chains.length,
      truncated: budgetExceeded,
    },
  };
}
