// tests/integration/phaseADetectionAccuracy.test.ts
// Phase A synthetic precision/recall corpus and file discovery regression tests (ARCH-01, ARCH-02, ARCH-06).

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { detectProviderSecrets } from '../../src/scanners/secrets/detectors/providerPatterns';
import { SecretScanner } from '../../src/scanners/secrets/scanner';
import { resolveCanonicalPath, walkFilesSafe } from '../../src/utils/filesystem/safeFs';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Phase A — Universal Detection Accuracy & Generated File Discovery', () => {
  test('ARCH-01 & ARCH-06: Measures Precision and Recall across labeled genuine secrets vs false-positive corpus', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const synthOpenAi = 'sk-proj-' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const synthJwt =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
      'eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.' +
      'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

    const dir = makeTempDir('st-phasea-corpus-');
    try {
      // Genuine positive samples (expect at least 1 actionable secret finding per file)
      const positives: Record<string, string> = {
        'src/pos_provider.ts': `export const gh = "${synthGh}";\nexport const oa = "${synthOpenAi}";\n`,
        'src/pos_entropy.ts': `const signingSecret = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";\n`,
        'src/pos_db.ts': `export const db = "postgresql://svc_app:xK9pQ2mR8vL4nW7z@db.internal:5432/prod";\n`,
        'src/pos_jwt.ts': `export const svcJwt = "${synthJwt}";\n`,
        'src/pos_bearer.ts': `const hdr = { Authorization: "Bearer xK9pQ2mR8vL4nW7zA1bC3dE5fG7hJ9kL" };\n`,
        'src/pos_password.ts': `const dbPassword = "MyProdPassword!2026";\n`,
        'src/pos_passphrase.ts': `const adminPassword = "correct horse battery staple 2026!";\n`,
        'config/pos_config.json': `{\n  "serviceApiKey": "live_svc_token_9988776655aabbcc"\n}\n`,
      };

      // Negative / non-credential samples (expect 0 medium/high/critical findings)
      const negatives: Record<string, string> = {
        'src/neg_ui_labels.tsx': `<input placeholder="Enter your password" aria-label="API Key Input" />\nconst apiKeyLabel = "Enter your API key";\n`,
        'src/neg_errors.ts': `const passwordError = "Password must be at least 8 characters long";\nconst secretMsg = "Invalid client secret provided by user";\n`,
        'src/neg_headers.ts': `const apiKeyHeader = "x-api-key";\nconst authTokenHeader = "x-auth-token";\n`,
        'src/neg_paths.ts': `const privateKeyPath = "/etc/ssl/private/server.key";\nconst refreshTokenRoute = "/api/v1/auth/refresh-token";\n`,
        'src/neg_placeholders.ts': `const h = "Bearer AAAAAAAAAAAAAAAAAAAAAAAA";\nconst d = "Bearer YOUR_ACCESS_TOKEN_HERE";\n`,
        'src/neg_echo.ts': `const ACCESS_TOKEN = "access_token";\nconst API_KEY = "OPENAI_API_KEY";\n`,
        'src/neg_fake_jwt.ts': `const fakeJwt = "eyJxxxxxxxxxx.yyyyyyyyyy.zzzzzzzzzz";\n`,
      };

      for (const [rel, content] of Object.entries({ ...positives, ...negatives })) {
        const full = path.join(dir, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }

      // Firebase public client config (calibrated rather than suppressed)
      const firebaseFile = path.join(dir, 'src/firebaseClient.ts');
      const synthFirebase = 'AIza' + 'SyA9kM2pQ7vL4nR8wZ1jF5hC3bN6yT0xE9q';
      fs.writeFileSync(
        firebaseFile,
        `export const firebaseConfig = { apiKey: "${synthFirebase}", projectId: "demo-app" };\n`
      );

      const out = await new SecretScanner().scan({
        projectRoot: dir,
        fileDiagnostics: [],
        config: loadScanConfig(dir, { overrides: { scanners: ['secrets'] } }),
      });

      const canonicalDir = resolveCanonicalPath(dir);
      const norm = (p: string) => path.relative(canonicalDir, p).replace(/\\/g, '/');
      const actionable = out.findings.filter((f) => f.severity !== 'info');

      let tp = 0;
      let fn = 0;
      for (const rel of Object.keys(positives)) {
        const hit = actionable.some((f) => norm(f.location.file) === rel);
        if (hit) tp++;
        else fn++;
      }

      let fp = 0;
      for (const rel of Object.keys(negatives)) {
        const hit = actionable.some((f) => norm(f.location.file) === rel);
        if (hit) fp++;
      }

      const precision = tp / (tp + fp);
      const recall = tp / (tp + fn);
      expect(fn).toBe(0);
      expect(fp).toBe(0);
      expect(precision).toBe(1);
      expect(recall).toBe(1);

      // Firebase client key preserved with calibrated severity/confidence and rationale
      const fbFinding = out.findings.find((f) => norm(f.location.file) === 'src/firebaseClient.ts');
      expect(fbFinding).toBeDefined();
      expect(fbFinding?.severity).toBe('medium');
      expect(fbFinding?.confidence).toBe('low');
      expect(fbFinding?.metadata?.contextDimensions).toContain('public_client_config');

      // Direct unit check on invalid JWT structure
      expect(detectProviderSecrets(['const bad = "eyJxxxxxxxxxx.yyyyyyyyyy.zzzzzzzzzz";'])).toHaveLength(0);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('ARCH-02: Excludes framework caches & generated artifacts transparently and honors explicit include overrides', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const dir = makeTempDir('st-phasea-fs-');
    try {
      const files: Record<string, string> = {
        'src/app.ts': 'export const app = true;\n',
        '.vite/deps/chunk.js': `export const tok = "${synthGh}";\n`,
        '.turbo/cache/log.json': '{"ok":true}\n',
        '.svelte-kit/generated/root.js': 'export default {};\n',
        '.parcel-cache/data.json': '{"a":1}\n',
        '.output/server/index.mjs': 'export {};\n',
        '.vercel/output/fn.js': 'export {};\n',
        '.netlify/functions/fn.js': 'export {};\n',
        '.expo/web/cache.json': '{}\n',
        '.angular/cache/v1/x.json': '{}\n',
        '.astro/types.d.ts': 'export {};\n',
        'out/index.js': 'console.log(1);\n',
        '.yarn/releases/yarn.cjs': 'module.exports = {};\n',
        '.pnpm-store/v3/index.json': '{}\n',
        'public/app.min.js': `var t="${synthGh}";\n`,
        'public/vendor.bundle.js': 'console.log(1);\n',
        'public/main.chunk.js': 'console.log(1);\n',
        'public/app.js.map': '{"version":3}\n',
        'tsconfig.tsbuildinfo': '{"program":{}}\n',
        'assets/logo.png': '\x89PNG\r\n\x1a\n',
      };

      for (const [rel, content] of Object.entries(files)) {
        const full = path.join(dir, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content, 'binary');
      }

      const cfg = loadScanConfig(dir);
      const walk = await walkFilesSafe(dir, {
        excludeDirs: cfg.excludeDirs,
        maxFileSizeBytes: cfg.maxFileSizeBytes,
      });

      const canonicalDir = resolveCanonicalPath(dir);
      const relWalked = walk.files.map((f) => path.relative(canonicalDir, f).replace(/\\/g, '/'));
      expect(relWalked).toEqual(['src/app.ts']);
      expect(walk.skippedGeneratedFiles).toBe(5);
      expect(walk.excludedDirsMatched).toEqual(
        expect.arrayContaining(['.vite', '.turbo', '.svelte-kit', '.output', '.vercel', 'out'])
      );
      expect(walk.diagnostics.filter((d) => d.code === 'GENERATED_FILE_SKIPPED')).toHaveLength(5);

      // Generated artifact skipping must not mark overallStatus as partial or failed
      const engine = new ScanEngine(createDefaultScannerRegistry());
      const defaultReport = await engine.run({ root: dir, scanners: ['secrets'], offline: true });
      expect(defaultReport.overallStatus).toBe('success');
      expect(defaultReport.findings).toHaveLength(0);
      expect(defaultReport.fileDiagnostics.some((d) => d.code === 'GENERATED_FILE_SKIPPED')).toBe(true);

      // Explicit include override scans generated file and detects secret safely
      const overrideReport = await engine.run({
        root: dir,
        scanners: ['secrets'],
        configOverrides: { include: ['public/app.min.js'] },
        offline: true,
      });
      expect(overrideReport.findings.some((f) => f.ruleId === 'SEC-SECRET-003')).toBe(true);
      expect(JSON.stringify(overrideReport)).not.toContain(synthGh);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
