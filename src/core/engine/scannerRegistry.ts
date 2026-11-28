// src/core/engine/scannerRegistry.ts
// Registry for modular security scanners.

import { Scanner } from './scanContext';
import { ScannerCategory } from '../findings/finding';

export class ScannerRegistry {
  private readonly scanners = new Map<ScannerCategory, Scanner>();

  register(scanner: Scanner): void {
    this.scanners.set(scanner.id, scanner);
  }

  unregister(id: ScannerCategory): boolean {
    return this.scanners.delete(id);
  }

  get(id: ScannerCategory): Scanner | undefined {
    return this.scanners.get(id);
  }

  has(id: ScannerCategory): boolean {
    return this.scanners.has(id);
  }

  list(): Scanner[] {
    return Array.from(this.scanners.values());
  }

  select(ids?: readonly ScannerCategory[]): Scanner[] {
    if (!ids || ids.length === 0) {
      return this.list();
    }
    const selected: Scanner[] = [];
    for (const id of ids) {
      const scanner = this.scanners.get(id);
      if (scanner) selected.push(scanner);
    }
    return selected;
  }
}
