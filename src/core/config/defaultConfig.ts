// src/core/config/defaultConfig.ts
// Default configuration for SecureTrail scans.

import { ScannerCategory, Severity } from '../findings/finding';
import { EnvironmentScannerConfig } from '../../scanners/environment/types';
import { DependencyScannerConfig } from '../../scanners/dependencies/types';
import { SastScannerConfig } from '../../scanners/sast/types';
import { RiskConfig } from '../../risk/types';

export interface SecureTrailConfig {
  scanners: ScannerCategory[];
  excludeDirs: string[];
  include?: string[];
  followSymlinks: boolean;
  maxFileSizeBytes: number;
  maxFiles: number;
  concurrency: number;
  scannerTimeoutMs: number;
  failOnSeverity?: Severity;
  allowlist: string[];
  configSource?: string;
  ignoredProjectConfig?: boolean;
  environment?: EnvironmentScannerConfig;
  dependencies?: DependencyScannerConfig;
  sast?: SastScannerConfig;
  risk?: Partial<RiskConfig>;
}

export const DEFAULT_EXCLUDE_DIRS: readonly string[] = [
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  '.vite',
  '.turbo',
  '.svelte-kit',
  '.parcel-cache',
  '.output',
  '.vercel',
  '.netlify',
  '.expo',
  '.angular',
  '.astro',
  '.docusaurus',
  '.storybook-static',
  'storybook-static',
  '.webpack',
  '.rollup.cache',
  '.yarn',
  '.pnpm-store',
  '.cache',
  'coverage',
  '__pycache__',
  '.git',
];

export const DEFAULT_SCAN_CONFIG: SecureTrailConfig = {
  // SAST is opt-in for initial release (--sast, --all, or sast.enabled: true)
  scanners: ['environment', 'secrets', 'dependencies'],
  excludeDirs: [...DEFAULT_EXCLUDE_DIRS],
  followSymlinks: false,
  maxFileSizeBytes: 1024 * 1024, // 1 MB
  maxFiles: 10_000,
  concurrency: 4,
  scannerTimeoutMs: 30_000,
  allowlist: [],
};
