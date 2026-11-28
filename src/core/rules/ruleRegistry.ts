// src/core/rules/ruleRegistry.ts
// Central registry for rule definitions across all scanners.

import { RuleMetadata } from './ruleMetadata';
import { ScannerCategory } from '../findings/finding';

export class RuleRegistry {
  private readonly rules = new Map<string, RuleMetadata>();

  register(rule: RuleMetadata): void {
    this.rules.set(rule.id, rule);
  }

  registerMany(rules: readonly RuleMetadata[]): void {
    for (const rule of rules) {
      this.register(rule);
    }
  }

  get(ruleId: string): RuleMetadata | undefined {
    return this.rules.get(ruleId);
  }

  has(ruleId: string): boolean {
    return this.rules.has(ruleId);
  }

  list(scanner?: ScannerCategory): RuleMetadata[] {
    const all = Array.from(this.rules.values());
    return scanner ? all.filter((r) => r.scanner === scanner) : all;
  }
}
