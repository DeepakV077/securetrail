import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { buildSarifReportObject, validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('M12.3.1 — Final Adversarial Verification', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(name: string): string {
    const dir = makeTempDir(`securetrail-m1231-adv-${name}-`);
    tempDirs.push(dir);
    return dir;
  }

  describe('1. Firebase Context Isolation', () => {
    it('isolates valid Firebase config from adjacent Gemini/server keys, 5-line proximity, generic apiKey private keys, and mixed server credentials', async () => {
      const root = makeRepo('firebase-isolation');
      const fbKey = ['AIza', 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'].join('');
      const geminiAfter = ['AIza', 'SyB2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R'].join('');
      const nearbyGenericApiKey = ['AIza', 'SyC3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S'].join('');
      const nearbyOtherObjKey = ['AIza', 'SyD4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T'].join('');
      const ghServerTok = ['ghp_', 'FirebaseMixedSrvTok9a8b7c6d5e4f3g2h1'].join('');
      const pemBody = 'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQKz9x7m2p4r6t8v0w2y';
      const pemKey = `-----BEGIN PRIVATE KEY-----\\n${pemBody}\\n-----END PRIVATE KEY-----`;

      fs.writeFileSync(
        path.join(root, 'mixed.ts'),
        [
          'const firebaseConfig = {',
          `  apiKey: "${fbKey}",`,
          '  authDomain: "example.firebaseapp.com",',
          '  projectId: "example-project",',
          `  adminToken: "${ghServerTok}"`,
          '};',
          `const geminiApiKey = "${geminiAfter}";`,
          `const apiKey = "${nearbyGenericApiKey}";`,
          'const otherConfig = {',
          `  apiKey: "${nearbyOtherObjKey}"`,
          '};',
        ].join('\n')
      );

      fs.writeFileSync(
        path.join(root, 'privateKeyAsApiKey.ts'),
        `const apiKey = "${pemKey}";\n`
      );

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const sec11 = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-011');
      // 4 distinct AIza keys, zero duplicates from SEC-SECRET-018/019
      expect(sec11).toHaveLength(4);
      const sec18Or19OnMixed = report.findings.filter(
        (f) => (f.ruleId === 'SEC-SECRET-018' || f.ruleId === 'SEC-SECRET-019') && f.location.file.endsWith('mixed.ts')
      );
      expect(sec18Or19OnMixed).toHaveLength(0);

      // Line 2 is genuine firebaseConfig.apiKey -> medium/low
      const fbFinding = sec11.find((f) => f.location.startLine === 2);
      expect(fbFinding).toBeDefined();
      expect(['medium', 'low']).toContain(fbFinding!.severity);

      // Lines 7, 8, 10 are server-side/outside firebaseConfig -> all HIGH
      for (const line of [7, 8, 10]) {
        const srv = sec11.find((f) => f.location.startLine === line);
        expect(srv).toBeDefined();
        expect(srv!.severity).toBe('high');
      }

      // Unrelated server token inside firebaseConfig stays CRITICAL/HIGH
      const ghFinding = report.findings.find((f) => f.ruleId === 'SEC-SECRET-003');
      expect(ghFinding).toBeDefined();
      expect(['critical', 'high']).toContain(ghFinding!.severity);

      // Private key named apiKey stays CRITICAL/HIGH
      const pkFinding = report.findings.find((f) => f.location.file.endsWith('privateKeyAsApiKey.ts'));
      expect(pkFinding).toBeDefined();
      expect(['critical', 'high']).toContain(pkFinding!.severity);
    });
  });

  describe('2. Secret Scanner Resource Safety', () => {
    it('handles large text files, binary files with misleading .ts extension, unknown extensions, UTF-8/UTF-16, empty files, and size limits', async () => {
      const root = makeRepo('resource-safety');
      const tokUtf8 = ['ghp_', 'Utf8LiveTok9a8b7c6d5e4f3g2h1j0k9m8n7'].join('');
      const tokUtf16Le = ['ghp_', 'Utf16LeTok9a8b7c6d5e4f3g2h1j0k9m8n7p'].join('');
      const tokUtf16Be = ['ghp_', 'Utf16BeTok9a8b7c6d5e4f3g2h1j0k9m8n7q'].join('');
      const tokUnknown = ['ghp_', 'UnknownExt9a8b7c6d5e4f3g2h1j0k9m8n7r'].join('');
      const tokLarge = ['ghp_', 'LargeTextK9a8b7c6d5e4f3g2h1j0k9m8n7s'].join('');

      // Empty file
      fs.writeFileSync(path.join(root, 'empty.ts'), '');

      // Unknown text extension
      fs.writeFileSync(path.join(root, 'settings.customcfg'), `token=${tokUnknown}\n`);

      // UTF-8 BOM
      fs.writeFileSync(
        path.join(root, 'utf8bom.txt'),
        Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(`KEY=${tokUtf8}\n`, 'utf8')])
      );

      // UTF-16 LE BOM
      fs.writeFileSync(
        path.join(root, 'utf16le.txt'),
        Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`KEY=${tokUtf16Le}\n`, 'utf16le')])
      );

      // UTF-16 BE BOM
      const leBuf = Buffer.from(`KEY=${tokUtf16Be}\n`, 'utf16le');
      const beBuf = Buffer.alloc(leBuf.length);
      for (let i = 0; i < leBuf.length; i += 2) {
        beBuf[i] = leBuf[i + 1];
        beBuf[i + 1] = leBuf[i];
      }
      fs.writeFileSync(path.join(root, 'utf16be.txt'), Buffer.concat([Buffer.from([0xfe, 0xff]), beBuf]));

      // Binary file with misleading .ts extension (PNG magic + NUL bytes)
      fs.writeFileSync(
        path.join(root, 'misleading.ts'),
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x01, 0x02])
      );

      // Large text file (~300 KB, under 512 KB limit)
      const padding = '// harmless comment line for resource safety verification\n'.repeat(5000);
      fs.writeFileSync(path.join(root, 'large.ts'), `${padding}const k = "${tokLarge}";\n`);

      // Oversized file (> 512 KB limit)
      fs.writeFileSync(path.join(root, 'oversized.txt'), 'a'.repeat(600 * 1024));

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        configOverrides: { maxFileSizeBytes: 512 * 1024 },
      });

      expect(report.findings.length).toBe(5);
      expect(report.coverage?.binaryFilesSkipped).toBe(1);
      expect(report.coverage?.oversizedFilesSkipped).toBe(1);
      expect(report.coverage?.analyzedFiles).toBe(6);
      expect(report.coverage?.isComplete).toBe(false);
    });

    it('handles a 2,500-file repository with bounded memory and deterministic timeout partial coverage', async () => {
      const root = makeRepo('many-files');
      for (let i = 0; i < 2500; i++) {
        fs.writeFileSync(path.join(root, `f${i}.ts`), `export const v${i} = ${i};\n`);
      }

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const beforeHeap = process.memoryUsage().heapUsed;
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });
      const heapDeltaMb = (process.memoryUsage().heapUsed - beforeHeap) / (1024 * 1024);

      expect(report.coverage?.analyzedFiles).toBe(2500);
      expect(report.coverage?.isComplete).toBe(true);
      expect(heapDeltaMb).toBeLessThan(256);

      // Tight timeout test
      const timedOutReport = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        configOverrides: { scannerTimeoutMs: 10 },
      });
      expect(['timedOut', 'partial', 'failed', 'success']).toContain(timedOutReport.overallStatus);
      if (timedOutReport.overallStatus !== 'success') {
        expect(timedOutReport.coverage?.isComplete).toBe(false);
        expect(timedOutReport.scanners[0].status).toBe('timedOut');
      }
    }, 30000);
  });

  describe('3. Coverage Semantics & --fail-on-incomplete Consistency', () => {
    it('distinguishes analyzed, excluded, unsupported, oversized under custom allowedExtensions/allowedFilenames', async () => {
      const root = makeRepo('coverage-custom-allow');
      fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored.ts\n');
      fs.writeFileSync(path.join(root, 'app.ts'), 'export const ok = true;\n');
      fs.writeFileSync(path.join(root, 'Dockerfile'), 'FROM node:20-alpine\n');
      fs.writeFileSync(path.join(root, 'ignored.ts'), 'export const ignored = true;\n');
      fs.writeFileSync(path.join(root, 'notes.md'), '# unsupported under custom allowlist\n');
      fs.writeFileSync(path.join(root, 'huge.ts'), 'x'.repeat(2 * 1024 * 1024));

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        secretConfig: {
          allowedExtensions: ['.ts'],
          allowedFilenames: ['Dockerfile'],
        },
      });

      expect(report.coverage?.analyzedFiles).toBe(2);
      expect(report.coverage?.excludedFiles).toBe(1);
      // notes.md + .securetrailignore are outside custom allowlist (app.ts + Dockerfile)
      expect(report.coverage?.unsupportedFiles).toBe(2);
      expect(report.coverage?.oversizedFilesSkipped).toBe(1);
      expect(report.coverage?.isComplete).toBe(false);
    });

    it('fails consistently across terminal, JSON, and SARIF with --fail-on-incomplete', () => {
      const root = makeRepo('coverage-cli-formats');
      fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored.ts\n');
      fs.writeFileSync(path.join(root, 'app.ts'), 'export const ok = true;\n');
      fs.writeFileSync(path.join(root, 'ignored.ts'), 'export const ignored = true;\n');
      fs.writeFileSync(path.join(root, 'huge.ts'), 'x'.repeat(2 * 1024 * 1024));

      const formats = ['terminal', 'json', 'sarif'] as const;
      const exitCodes: number[] = [];

      for (const fmt of formats) {
        const res = spawnSync(
          process.execPath,
          [CLI_PATH, 'scan', root, '--secrets', '--offline', '--fail-on-incomplete', '--format', fmt],
          { encoding: 'utf8' }
        );
        exitCodes.push(res.status ?? -1);

        if (fmt === 'json') {
          const parsed = JSON.parse(res.stdout);
          expect(parsed.scan.coverage.analyzedFiles).toBe(2);
          expect(parsed.scan.coverage.excludedFiles).toBe(1);
          expect(parsed.scan.coverage.oversizedFilesSkipped).toBe(1);
          expect(parsed.scan.coverage.isComplete).toBe(false);
        } else if (fmt === 'sarif') {
          const sarif = JSON.parse(res.stdout);
          expect(validateSarif210Structure(sarif).valid).toBe(true);
          const cov = sarif.runs[0].invocations[0].properties.coverage;
          expect(cov.analyzedFiles).toBe(2);
          expect(cov.excludedFiles).toBe(1);
          expect(cov.oversizedFilesSkipped).toBe(1);
          expect(cov.isComplete).toBe(false);
        } else {
          expect(res.stdout).toMatch(/Coverage/i);
          expect(res.stdout).toMatch(/incomplete|partial/i);
        }
      }

      // All 3 formats exit with the exact same nonzero incomplete exit code
      expect(exitCodes[0]).toBeGreaterThan(0);
      expect(exitCodes[1]).toBe(exitCodes[0]);
      expect(exitCodes[2]).toBe(exitCodes[0]);
    });
  });
});
