import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import { buildJsonReportObject } from '../../src/reporting/reporters/json/jsonReporter';
import { buildSarifReportObject, validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { formatTerminalReport } from '../../src/reporting/reporters/terminal/terminalReporter';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('M12.3.1 — Release Blocker Corrections (P0-A & P0-B)', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(name: string): string {
    const dir = makeTempDir(`securetrail-m1231-${name}-`);
    tempDirs.push(dir);
    return dir;
  }

  describe('P0-A: Google API Key & Firebase Context Calibration', () => {
    it('keeps server-side Gemini/Google API keys HIGH and fails default CLI scan', () => {
      const root = makeRepo('gemini-high');
      const geminiKey = ['AIza', 'SyB7mN9pQ2rS4tV6wX8yZ1aB3cD5eF7gH9j'].join('');
      fs.writeFileSync(
        path.join(root, 'server.ts'),
        `const geminiApiKey = "${geminiKey}";\nexport default geminiApiKey;\n`
      );

      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'scan', root, '--secrets', '--offline', '--format', 'json'],
        { encoding: 'utf8' }
      );
      expect(cliRes.status).toBe(1);
      const parsed = JSON.parse(cliRes.stdout);
      const findings = parsed.findings.filter((f: { ruleId: string }) => f.ruleId === 'SEC-SECRET-011');
      expect(findings).toHaveLength(1);
      expect(findings[0].severity).toBe('high');
    });

    it('calibrates genuine multi-line Firebase web config to MEDIUM/LOW with restriction advice and zero duplicates', async () => {
      const root = makeRepo('firebase-multiline');
      const fbKey = ['AIza', 'SyC8nP3qR5tU7vW9xY1zA2bC4dE6fG8hJ0k'].join('');
      fs.writeFileSync(
        path.join(root, 'firebase.ts'),
        [
          'const firebaseConfig = {',
          `  apiKey: "${fbKey}",`,
          '  authDomain: "example.firebaseapp.com",',
          '  projectId: "example-project"',
          '};',
          'export default firebaseConfig;',
        ].join('\n')
      );

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.findings).toHaveLength(1);
      expect(report.findings[0].ruleId).toBe('SEC-SECRET-011');
      expect(['medium', 'low']).toContain(report.findings[0].severity);
      expect(report.findings[0].remediation).toMatch(/referrer|allowed APIs/i);
    });

    it('does not downgrade misleading or incomplete Firebase-like contexts', async () => {
      const root = makeRepo('misleading-firebase');
      const key1 = ['AIza', 'SyD1aB2cD3eF4gH5iJ6kL7mN8oP9qR0sT1u'].join('');
      const key2 = ['AIza', 'SyE2bC3dE4fG5hI6jK7lM8nO9pQ0rS1tU2v'].join('');
      fs.writeFileSync(
        path.join(root, 'misleading.ts'),
        [
          'const firebaseConfig = {',
          `  geminiApiKey: "${key1}",`,
          '  projectId: "example-project"',
          '};',
          'const fakeFirebaseConfig = {};',
          `const serverApiKey = "${key2}";`,
        ].join('\n')
      );

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const sec11 = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-011');
      expect(sec11).toHaveLength(2);
      expect(sec11.every((f) => f.severity === 'high')).toBe(true);
    });
  });

  describe('P0-B: Secret Scanner Text Discovery & Coverage Contract', () => {
    it('scans .dart, .html, .ipynb, and .prisma text files and detects planted secrets', async () => {
      const root = makeRepo('twelve-types');
      const tokDart = ['ghp_', 'DartSecret9876543210AbCdEfGhIjKlMnOp'].join('');
      const tokHtml = ['ghp_', 'HtmlSecret9876543210AbCdEfGhIjKlMnOp'].join('');
      const tokIpynb = ['ghp_', 'IpynbSecrt9876543210AbCdEfGhIjKlMnOp'].join('');
      const tokPrisma = 'postgresql://prisma_user:PrismaPass_987654@db.internal:5432/app';

      fs.writeFileSync(path.join(root, 'main.dart'), `final token = "${tokDart}";\n`);
      fs.writeFileSync(path.join(root, 'index.html'), `<script>const t = "${tokHtml}";</script>\n`);
      fs.writeFileSync(
        path.join(root, 'notebook.ipynb'),
        JSON.stringify({ cells: [{ cell_type: 'code', source: [`token = "${tokIpynb}"`] }] })
      );
      fs.writeFileSync(
        path.join(root, 'schema.prisma'),
        `datasource db {\n  provider = "postgresql"\n  url = "${tokPrisma}"\n}\n`
      );
      // Binary file must still be skipped as binary, not analyzed as text
      fs.writeFileSync(path.join(root, 'raw.dat'), Buffer.from([0x41, 0x00, 0x42, 0x43]));

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.coverage?.analyzedFiles).toBe(4);
      expect(report.coverage?.binaryFilesSkipped).toBe(1);
      expect(report.coverage?.scanners?.secrets.isComplete).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'main.dart' && f.ruleId === 'SEC-SECRET-003')).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'index.html' && f.ruleId === 'SEC-SECRET-003')).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'notebook.ipynb' && f.ruleId === 'SEC-SECRET-003')).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'schema.prisma' && f.ruleId === 'SEC-SECRET-013')).toBe(true);
    });

    it('marks scan incomplete and exits nonzero under --fail-on-incomplete when configured allowlist skips eligible files', async () => {
      const root = makeRepo('incomplete-secret-filter');
      fs.writeFileSync(path.join(root, 'main.dart'), 'final ok = true;\n');
      fs.writeFileSync(path.join(root, 'schema.prisma'), 'datasource db { provider = "sqlite" }\n');

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({
        root,
        scanners: ['secrets'],
        secretConfig: { allowedExtensions: ['.ts'] },
        offline: true,
      });

      expect(report.overallStatus).toBe('partial');
      expect(report.coverage?.analyzedFiles).toBe(0);
      expect(report.coverage?.unsupportedFiles).toBe(2);
      expect(report.coverage?.isComplete).toBe(false);
      expect(report.coverage?.scanners?.secrets.isComplete).toBe(false);

      const norm = normalizeScanReport(report);
      const term = formatTerminalReport(norm, { noColor: true });
      const jsonObj = buildJsonReportObject(norm);
      const sarifObj = buildSarifReportObject(norm);
      const sarifCov = (sarifObj.runs[0].invocations[0] as unknown as { properties?: { coverage?: Record<string, unknown> } }).properties?.coverage;

      expect(term).toContain('Coverage:  INCOMPLETE');
      expect(jsonObj.scan.coverage?.isComplete).toBe(false);
      expect(sarifCov?.isComplete).toBe(false);
      expect(validateSarif210Structure(sarifObj).valid).toBe(true);

      // CLI --fail-on-incomplete on a repo where all eligible files fail decoding (truncated UTF-16)
      const truncDir = makeRepo('incomplete-cli');
      fs.writeFileSync(path.join(truncDir, 'broken.dart'), Buffer.from([0xff, 0xfe, 0x61, 0x00, 0x62]));
      const cliRes = spawnSync(
        process.execPath,
        [CLI_PATH, 'scan', truncDir, '--secrets', '--offline', '--fail-on-incomplete', '--format', 'json'],
        { encoding: 'utf8' }
      );
      expect(cliRes.status).toBe(1);
      const parsed = JSON.parse(cliRes.stdout);
      expect(parsed.scan.status).toBe('partial');
      expect(parsed.scan.coverage.isComplete).toBe(false);
    });
  });
});
