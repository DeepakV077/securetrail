// tests/integration/m12Stage4CliDx.test.ts
// M12 Stage 4: Professional CLI, Exit-Code Contract, Help/Error UX & Machine-Readable Output

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { validateJsonReportStructure } from '../../src/reporting/reporters/json/jsonReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s4-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

function runCli(args: string[], cwd?: string) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: 'utf8',
  });
}

describe('M12 Stage 4: Professional CLI & Developer Experience', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('1 & 5. --version and --help work consistently across all commands with practical examples', () => {
    const ver = runCli(['--version']);
    expect(ver.status).toBe(0);
    expect(ver.stdout.trim()).toBe(SECURETRAIL_VERSION);

    const rootHelp = runCli(['--help']);
    expect(rootHelp.status).toBe(0);
    expect(rootHelp.stdout).toContain('securetrail scan .');
    expect(rootHelp.stdout).toContain('securetrail risk .');
    expect(rootHelp.stdout).toContain('securetrail services');
    expect(rootHelp.stdout).toContain('securetrail config validate');
    expect(rootHelp.stdout).toContain('securetrail config show');
    expect(rootHelp.stdout).toContain('Exit Codes:');

    for (const sub of [
      ['scan', '--help'],
      ['risk', '--help'],
      ['services', '--help'],
      ['config', '--help'],
      ['config', 'validate', '--help'],
      ['config', 'show', '--help'],
      ['check', '--help'],
    ]) {
      const h = runCli(sub);
      expect(h.status).toBe(0);
      expect(h.stdout.length).toBeGreaterThan(20);
    }
  });

  test('2, 3 & 4. Unknown flags, invalid options, and invalid config exit with code 2', () => {
    const unknownFlag = runCli(['scan', '--nonexistent-flag']);
    expect(unknownFlag.status).toBe(2);

    const badFailOn = runCli(['scan', '.', '--fail-on', 'bogus']);
    expect(badFailOn.status).toBe(2);
    expect(badFailOn.stderr).toContain('INVALID_OPTION');

    const badPrio = runCli(['risk', '.', '--min-priority', 'P9']);
    expect(badPrio.status).toBe(2);
    expect(badPrio.stderr).toContain('INVALID_OPTION');

    const badConfigDir = makeTempDir({
      '.securetrailrc.json': '{ not valid json',
    });
    tempDirs.push(badConfigDir);

    expect(runCli(['scan', badConfigDir, '--offline']).status).toBe(2);
    expect(runCli(['risk', badConfigDir, '--offline']).status).toBe(2);
    expect(runCli(['config', 'validate', badConfigDir]).status).toBe(2);
    expect(runCli(['config', 'show', badConfigDir]).status).toBe(2);
  });

  test('6. Exit-code contract: 0 clean, 1 findings, 1 incomplete under --fail-on-incomplete', () => {
    const cleanDir = makeTempDir({
      'src/index.ts': 'export const x = 1;\n',
    });
    tempDirs.push(cleanDir);
    const cleanRes = runCli(['scan', cleanDir, '--secrets', '--offline', '--format', 'json']);
    expect(cleanRes.status).toBe(0);

    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const findingDir = makeTempDir({
      'src/app.ts': `export const token = "${synthGh}";\n`,
    });
    tempDirs.push(findingDir);
    const findingRes = runCli([
      'scan',
      findingDir,
      '--secrets',
      '--offline',
      '--fail-on',
      'high',
      '--format',
      'terminal',
      '--no-color',
    ]);
    expect(findingRes.status).toBe(1);
    expect(findingRes.stdout).toContain('NEXT STEPS');
    expect(findingRes.stdout).not.toContain(synthGh);

    const partialDir = makeTempDir({
      'a.ts': 'export const a = 1;\n',
      'b.ts': 'export const b = 2;\n',
      '.securetrailrc.json': JSON.stringify({ maxFiles: 1 }),
    });
    tempDirs.push(partialDir);
    const partialRes = runCli([
      'scan',
      partialDir,
      '--secrets',
      '--offline',
      '--fail-on-incomplete',
      '--format',
      'json',
    ]);
    expect(partialRes.status).toBe(1);
    const parsed = JSON.parse(partialRes.stdout);
    expect(parsed.scan.status).toBe('partial');
  });

  test('7. Legacy check preserves JSON output and rejects invalid --output format with exit code 2', () => {
    const dir = makeTempDir({
      '.env': 'API_KEY=hello\n',
      'index.js': 'console.log(process.env.API_KEY);\n',
    });
    tempDirs.push(dir);

    const ok = runCli(['check', dir, '--output', 'json']);
    expect(ok.status).toBe(0);
    const parsed = JSON.parse(ok.stdout);
    expect(Array.isArray(parsed.missing)).toBe(true);

    const bad = runCli(['check', dir, '--output', 'xml']);
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain('UNSUPPORTED_FORMAT');
  });

  test('8, 9 & 10. JSON purity, SARIF validity, and config show redaction + effective scanners', () => {
    const synthToken = 'ghp_' + 'z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4j3i2';
    const dir = makeTempDir({
      '.securetrailrc.json': JSON.stringify({
        scanners: ['secrets', 'sast'],
        allowlist: [synthToken],
      }),
      'src/app.ts': 'export const ok = 42;\n',
    });
    tempDirs.push(dir);

    const cfgShow = runCli(['config', 'show', dir]);
    expect(cfgShow.status).toBe(0);
    const cfgObj = JSON.parse(cfgShow.stdout);
    expect(cfgObj.scanners).toEqual(['secrets', 'sast']);
    expect(cfgObj.sast.enabled).toBe(true);
    expect(cfgObj.allowlist).toEqual(['[REDACTED]']);
    expect(cfgShow.stdout).not.toContain(synthToken);

    const jsonScan = runCli(['scan', dir, '--offline', '--format', 'json']);
    expect(jsonScan.status).toBe(0);
    const jsonObj = JSON.parse(jsonScan.stdout);
    expect(validateJsonReportStructure(jsonObj)).toEqual({ valid: true, errors: [] });
    // Config-defined scanners ['secrets', 'sast'] were respected when no CLI scanner flags were passed
    expect(jsonObj.scan.scanners.map((s: { scannerId: string }) => s.scannerId).sort()).toEqual(['sast', 'secrets']);

    const sarifScan = runCli(['scan', dir, '--offline', '--format', 'sarif']);
    expect(sarifScan.status).toBe(0);
    const sarifObj = JSON.parse(sarifScan.stdout);
    expect(validateSarif210Structure(sarifObj)).toEqual({ valid: true, errors: [] });
  });
});
