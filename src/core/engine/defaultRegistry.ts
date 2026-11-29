// src/core/engine/defaultRegistry.ts
// Canonical factory for SecureTrail's default security scanner registry.

import { DependencyScanner } from '../../scanners/dependencies';
import { EnvironmentScanner } from '../../scanners/environment';
import { SastScanner } from '../../scanners/sast';
import { SecretScanner } from '../../scanners/secrets';
import { ScannerCategory } from '../findings/finding';
import { SECURETRAIL_VERSION } from '../version';
import { ScannerRegistry } from './scannerRegistry';

export interface ServiceDescriptor {
  id: string;
  name: string;
  version: string;
  kind: 'scanner' | 'intelligence';
  defaultEnabled: boolean;
  description: string;
}

const SCANNER_DESCRIPTIONS: Record<ScannerCategory, { defaultEnabled: boolean; description: string }> = {
  secrets: {
    defaultEnabled: true,
    description: 'Detect exposed credentials, API keys, private keys, and high-entropy tokens',
  },
  environment: {
    defaultEnabled: true,
    description: 'Identify insecure .env exposure, framework misconfigurations, and unsafe defaults',
  },
  dependencies: {
    defaultEnabled: true,
    description: 'Detect vulnerable packages and lockfile/supply-chain issues via OSV',
  },
  sast: {
    defaultEnabled: false,
    description: 'Static Application Security Testing for JS/TS (opt-in via --sast or --all)',
  },
};

const INTELLIGENCE_ENGINES: readonly ServiceDescriptor[] = [
  {
    id: 'risk',
    name: 'Risk Assessment & Security Intelligence',
    version: SECURETRAIL_VERSION,
    kind: 'intelligence',
    defaultEnabled: false,
    description: 'Evaluates risk scores, correlations, attack chains, P0-P4 priority, and posture (opt-in via --risk)',
  },
];

/**
 * Create a fresh ScannerRegistry populated with all built-in security scanners.
 * RiskEngine is an intelligence layer, not a scanner, so it is never registered here.
 */
export function createDefaultScannerRegistry(): ScannerRegistry {
  const registry = new ScannerRegistry();
  registry.register(new SecretScanner());
  registry.register(new EnvironmentScanner());
  registry.register(new DependencyScanner());
  registry.register(new SastScanner());
  return registry;
}

/**
 * Dynamically list all registered scanners from the registry alongside intelligence engines
 * in deterministic order without executing any scanner.
 */
export function listRegisteredServices(registry: ScannerRegistry): {
  scanners: ServiceDescriptor[];
  intelligenceEngines: ServiceDescriptor[];
} {
  const scanners: ServiceDescriptor[] = registry
    .list()
    .map((s) => {
      const meta = SCANNER_DESCRIPTIONS[s.id];
      return {
        id: s.id,
        name: s.name,
        version: s.version,
        kind: 'scanner' as const,
        defaultEnabled: meta?.defaultEnabled ?? true,
        description: meta?.description ?? s.name,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));

  return {
    scanners,
    intelligenceEngines: [...INTELLIGENCE_ENGINES],
  };
}
