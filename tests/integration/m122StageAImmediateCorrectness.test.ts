// tests/integration/m122StageAImmediateCorrectness.test.ts
// M12.2 Stage A: Immediate Correctness (Stdout Flush >64KB, Invalid Roots, 5000-file --all,
// Deterministic Timeouts, package.json: null, and Unsupported File Coverage)

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry, ScanEngine } from '../../src/core';
import { validateJsonReportStructure } from '../../src/reporting/reporters/json/jsonReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(files: Record<string, string> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m122-a-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('M12.2 Stage A: Immediate Correctness', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
    }
    tempDirs.length = 0;
  });

  test('1.1 Large JSON and SARIF stdout (>65,536 bytes) is never truncated before process exit', () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const files: Record<string, string> = {};
    // 250 files with findings produces >200KB JSON and >200KB SARIF
    for (let i = 0; i < 250; i++) {
      files[`src/f${i}.ts`] = `export const k${i} = "${synthGh}";\n`;
    }
    const dir = makeTempDir(files);
    tempDirs.push(dir);

    const jsonRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--secrets', '--offline', '--format', 'json'],
      { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 }
    );
    expect(jsonRes.status).toBe(1);
    expect(Buffer.byteLength(jsonRes.stdout, 'utf8')).toBeGreaterThan(65_537);
    const parsedJson = JSON.parse(jsonRes.stdout);
    expect(validateJsonReportStructure(parsedJson)).toEqual({ valid: true, errors: [] });
    expect(parsedJson.findings.length).toBe(250);

    const sarifRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', dir, '--secrets', '--offline', '--format', 'sarif'],
      { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 }
    );
    expect(sarifRes.status).toBe(1);
    expect(Buffer.byteLength(sarifRes.stdout, 'utf8')).toBeGreaterThan(65_537);
    const parsedSarif = JSON.parse(sarifRes.stdout);
    expect(validateSarif210Structure(parsedSarif)).toEqual({ valid: true, errors: [] });
    expect(parsedSarif.runs[0].results.length).toBe(250);
  }, 30_000);

  test('1.2 Missing, empty, and non-directory scan roots fail with exit code 2', () => {
    const dir = makeTempDir({ 'file.txt': 'hello' });
    tempDirs.push(dir);

    const missing = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', path.join(dir, 'does-not-exist'), '--fail-on-incomplete', '--offline', '--format', 'json'],
      { encoding: 'utf8' }
    );
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain('INVALID_ROOT');

    const regularFile = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', path.join(dir, 'file.txt'), '--offline'],
      { encoding: 'utf8' }
    );
    expect(regularFile.status).toBe(2);
    expect(regularFile.stderr).toContain('INVALID_ROOT');

    const emptyRoot = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '', '--offline'],
      { encoding: 'utf8' }
    );
    expect(emptyRoot.status).toBe(2);
    expect(emptyRoot.stderr).toContain('INVALID_ROOT');
  }, 15_000);

  test('1.3 --all on 5,000-file fixture detects planted synthetic secret without starvation', async () => {
    const dir = makeTempDir();
    tempDirs.push(dir);
    for (let i = 0; i < 4999; i++) {
      const fp = path.join(dir, 'src', `b${Math.floor(i / 250)}`, `f${i}.ts`);
      fs.mkdirSync(path.dirname(fp), { recursive: true });
      fs.writeFileSync(fp, `export const v${i} = ${i};\n`, 'utf8');
    }
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const secretFile = path.join(dir, 'src', 'z_last', 'secret.ts');
    fs.mkdirSync(path.dirname(secretFile), { recursive: true });
    fs.writeFileSync(secretFile, `export const tok = "${synthGh}";\n`, 'utf8');

    const rep = await new ScanEngine(createDefaultScannerRegistry()).run({
      root: dir,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
    });
    expect(rep.findings.some((f) => f.scanner === 'secrets' && f.location.file.includes('secret.ts'))).toBe(true);
  }, 90_000);

  test('3.2 package.json containing null produces controlled diagnostic instead of crashing', async () => {
    const dir = makeTempDir({
      'package.json': 'null',
      'index.js': 'export const x = 1;\n',
    });
    tempDirs.push(dir);

    const rep = await new ScanEngine(createDefaultScannerRegistry()).run({
      root: dir,
      scanners: ['environment', 'dependencies'],
      offline: true,
    });
    expect(rep.scanners.find((s) => s.scannerId === 'environment')?.status).toBe('success');
    const dep = rep.scanners.find((s) => s.scannerId === 'dependencies')!;
    expect(dep.status).toBe('partial');
    expect(dep.diagnostics.some((d) => d.code === 'MANIFEST_MALFORMED')).toBe(true);
  });

  test('2.1 Multi-language secret detection covers Java, Go, Terraform, PEM, TXT, Ruby, Dockerfile', async () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const dir = makeTempDir({
      'App.java': `String k = "${synthGh}";\n`,
      'main.go': `var k = "${synthGh}"\n`,
      'main.tf': `aws_key = "${synthGh}"\n`,
      'cert.pem': `key=${synthGh}\n`,
      'notes.txt': `GITHUB_TOKEN=${synthGh}\n`,
      'app.rb': `KEY = "${synthGh}"\n`,
      Dockerfile: `ENV GITHUB_TOKEN=${synthGh}\n`,
    });
    tempDirs.push(dir);

    const rep = await new ScanEngine(createDefaultScannerRegistry()).run({
      root: dir,
      scanners: ['secrets'],
    });
    const filesFound = new Set(rep.findings.map((f) => path.basename(f.location.file)));
    for (const expected of ['App.java', 'main.go', 'main.tf', 'cert.pem', 'notes.txt', 'app.rb', 'Dockerfile']) {
      expect(filesFound.has(expected)).toBe(true);
    }
    expect(rep.coverage?.analyzedFiles).toBe(7);
  });
});
