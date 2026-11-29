// src/core/version.ts
// Single authoritative runtime version resolver backed by package.json.

import * as fs from 'fs';
import * as path from 'path';

const UNKNOWN_VERSION_FALLBACK = '0.0.0-unknown';

function resolvePackageVersion(): { version: string; warning?: string } {
  let dir = __dirname;
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(dir, 'package.json');
    try {
      if (fs.existsSync(pkgPath)) {
        const raw = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as { name?: unknown; version?: unknown };
        if (raw.name === 'securetrail' && typeof raw.version === 'string' && raw.version.trim()) {
          return { version: raw.version.trim() };
        }
      }
    } catch {
      // Continue walking up or return explicit unknown fallback
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return {
    version: UNKNOWN_VERSION_FALLBACK,
    warning: 'Unable to resolve SecureTrail version from package.json; using fallback.',
  };
}

const resolved = resolvePackageVersion();
export const SECURETRAIL_VERSION: string = resolved.version;
export const VERSION_RESOLUTION_WARNING: string | undefined = resolved.warning;
