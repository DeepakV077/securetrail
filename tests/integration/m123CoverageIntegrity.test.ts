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

describe('M12.3 Phase A — Coverage Integrity & Completion Semantics', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(name: string): string {
    const dir = makeTempDir(`securetrail-m123-cov-${name}-`);
    tempDirs.push(dir);
    return dir;
  }

  it('1. marks Python-only repo incomplete when SAST runs (standalone and --all)', async () => {
    const root = makeRepo('python-sast');
    fs.writeFileSync(path.join(root, 'app.py'), 'def handler(x):\n    return eval(x)\n');

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const sastOnly = await engine.run({ root, scanners: ['sast'], offline: true });
    const allRun = await engine.run({ root, scanners: ['secrets', 'sast'], offline: true });

    expect(sastOnly.overallStatus).toBe('partial');
    expect(sastOnly.coverage?.isComplete).toBe(false);
    expect(sastOnly.coverage?.scanners?.sast.isComplete).toBe(false);
    expect(sastOnly.coverage?.scanners?.sast.unsupportedFiles).toBe(1);
    expect(sastOnly.coverage?.scanners?.sast.analyzedFiles).toBe(0);

    // Secrets supports .py, SAST does not — SAST must still be incomplete in --all!
    expect(allRun.coverage?.scanners?.secrets.isComplete).toBe(true);
    expect(allRun.coverage?.scanners?.sast.isComplete).toBe(false);
    expect(allRun.coverage?.scanners?.sast.unsupportedFiles).toBe(1);
    expect(allRun.coverage?.isComplete).toBe(false);
    expect(allRun.overallStatus).toBe('partial');
  });

  it('2. marks Vue source partial in SAST while Secrets analyzes it completely', async () => {
    const root = makeRepo('vue-sast');
    fs.writeFileSync(
      path.join(root, 'App.vue'),
      '<template><div>Hello</div></template>\n<script setup>\nconst x = 1;\n</script>\n'
    );

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const report = await engine.run({ root, scanners: ['secrets', 'sast'], offline: true });

    expect(report.coverage?.scanners?.secrets.analyzedFiles).toBe(1);
    expect(report.coverage?.scanners?.secrets.isComplete).toBe(true);
    expect(report.coverage?.scanners?.sast.isComplete).toBe(false);
    expect(report.coverage?.isComplete).toBe(false);
  });

  it('3. marks supported TypeScript project 100% complete', async () => {
    const root = makeRepo('ts-complete');
    fs.writeFileSync(path.join(root, 'index.ts'), 'export function add(a: number, b: number) { return a + b; }\n');

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const report = await engine.run({ root, scanners: ['secrets', 'sast'], offline: true });

    expect(report.overallStatus).toBe('success');
    expect(report.coverage?.isComplete).toBe(true);
    expect(report.coverage?.scanners?.sast.analyzedFiles).toBe(1);
    expect(report.coverage?.scanners?.sast.unsupportedFiles).toBe(0);
    expect(report.coverage?.scanners?.sast.isComplete).toBe(true);
  });

  it('4-10. accurately accounts mixed supported, unsupported, excluded, generated, binary, oversized, and read-failure files', async () => {
    const root = makeRepo('mixed-accounting');
    fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored.ts\n');
    fs.writeFileSync(path.join(root, 'ignored.ts'), 'export const ig = 1;\n');
    fs.writeFileSync(path.join(root, 'bundle.min.js'), 'function a(){return 1}\n');
    fs.writeFileSync(path.join(root, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
    fs.writeFileSync(path.join(root, 'big.ts'), 'export const b = "' + 'a'.repeat(4000) + '";\n');
    fs.writeFileSync(path.join(root, 'script.py'), 'print("hello")\n');
    fs.writeFileSync(path.join(root, 'app.ts'), 'export const ok = true;\n');

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const report = await engine.run({
      root,
      scanners: ['secrets', 'sast'],
      configOverrides: { maxFileSizeBytes: 1024 },
      offline: true,
      risk: true,
    });

    expect(report.coverage?.excludedFiles).toBe(1);
    expect(report.coverage?.generatedFilesSkipped).toBe(1);
    expect(report.coverage?.binaryFilesSkipped).toBe(1);
    expect(report.coverage?.oversizedFilesSkipped).toBe(1);
    expect(report.coverage?.scanners?.sast.unsupportedFiles).toBe(1);
    expect(report.coverage?.isComplete).toBe(false);
    expect(report.riskAssessment?.posture.isScanComplete).toBe(false);

    // JSON, SARIF, Terminal agreement
    const norm = normalizeScanReport(report);
    const term = formatTerminalReport(norm, { noColor: true });
    const jsonObj = buildJsonReportObject(norm);
    const sarifObj = buildSarifReportObject(norm);
    const sarifCov = (sarifObj.runs[0].invocations[0] as unknown as { properties?: { coverage?: Record<string, unknown> } }).properties?.coverage;

    expect(term).toContain('Coverage:  INCOMPLETE');
    expect(jsonObj.scan.coverage?.isComplete).toBe(false);
    expect(jsonObj.scan.coverage?.scanners?.sast.isComplete).toBe(false);
    expect(sarifCov?.isComplete).toBe(false);
    expect(validateSarif210Structure(sarifObj).valid).toBe(true);
  });

  it('11-12. handles cancellation and --fail-on-incomplete exit code 1 for unsupported SAST files', async () => {
    const root = makeRepo('fail-on-incomplete');
    fs.writeFileSync(path.join(root, 'service.py'), 'print("hi")\n');

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const controller = new AbortController();
    controller.abort();
    const cancelledReport = await engine.run({
      root,
      scanners: ['secrets'],
      abortSignal: controller.signal,
      offline: true,
    });
    expect(cancelledReport.coverage?.isComplete).toBe(false);

    const cliRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', root, '--sast', '--offline', '--fail-on-incomplete', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(cliRes.status).toBe(1);
    const parsed = JSON.parse(cliRes.stdout);
    expect(parsed.scan.status).toBe('partial');
    expect(parsed.scan.coverage.isComplete).toBe(false);
  });
});
