// src/scanners/sast/analysis/confidence.ts
// Confidence scoring considering flow type, AST parse health, and sanitizer context.

import { Confidence } from '../../../core/findings/finding';
import { ParsedSastFile, TaintInfo } from '../types';

export function scoreFindingConfidence(
  baseConfidence: Confidence,
  file: ParsedSastFile,
  taint?: TaintInfo | null
): Confidence {
  let score = baseConfidence === 'high' ? 3 : baseConfidence === 'medium' ? 2 : 1;

  // Reduce confidence if the file had material AST parse errors (recovered AST)
  if (file.hasMaterialParseErrors) {
    score = Math.max(1, score - 1);
  }

  // Slightly reduce confidence for multi-hop interprocedural flows
  if (taint && taint.propagationPath.some((p) => p.startsWith('call:'))) {
    score = Math.max(1, score - 1);
  }

  if (score >= 3) return 'high';
  if (score === 2) return 'medium';
  return 'low';
}
