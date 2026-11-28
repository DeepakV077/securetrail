// src/core/rules/ruleMetadata.ts
// Metadata schema for SecureTrail security rules.

import { ScannerCategory, Severity } from '../findings/finding';

export interface RuleMetadata {
  id: string;
  name: string;
  scanner: ScannerCategory;
  defaultSeverity: Severity;
  shortDescription: string;
  fullDescription: string;
  remediation: string;
  tags: string[];
  references?: string[];
}
