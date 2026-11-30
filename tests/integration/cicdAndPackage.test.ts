// tests/integration/cicdAndPackage.test.ts
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';

const ROOT = path.resolve(__dirname, '../..');
const CLI_PATH = path.join(ROOT, 'dist/cli.js');

describe('M8 Stage 3: GitHub Action, CI Workflow & Package Metadata', () => {
  test('action.yml preserves legacy defaults and adds scan mode with upload-sarif@v4', () => {
    const actionYml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf-8');
    expect(actionYml).toContain("using: 'composite'");
    expect(actionYml).toContain("default: 'check'");
    expect(actionYml).toContain('github/codeql-action/upload-sarif@v4');
    expect(actionYml).toContain('dead-count:');
    expect(actionYml).toContain('missing-count:');
    expect(actionYml).toContain('passed:');
    expect(actionYml).not.toContain('|| true');
    expect(actionYml).not.toContain('npm install -g securetrail');
    expect(actionYml).not.toContain('rm -f "$INPUT_SARIF_FILE"');
    expect(actionYml).toContain('--output-file');
  });

  test('.github/workflows/securetrail.yml enforces least-privilege permissions and fork-safe upload', () => {
    const wf = fs.readFileSync(path.join(ROOT, '.github/workflows/securetrail.yml'), 'utf-8');
    expect(wf).toContain('contents: read');
    expect(wf).toContain('security-events: write');
    expect(wf).toContain('github/codeql-action/upload-sarif@v4');
    expect(wf).toContain('github.event.pull_request.head.repo.full_name == github.repository');
    expect(wf).not.toContain('continue-on-error: true');
    expect(wf).not.toContain('|| true');
    expect(wf).toContain('scan . --scanner dependencies --ignore-project-config');
    expect(wf).toContain('--fail-on-incomplete');
    expect(wf).toContain('scripts/validate-ci-sarif.js');
  });

  test('package.json metadata and CLI version are aligned', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8'));
    expect(pkg.name).toBe('securetrail');
    expect(pkg.version).toBe('1.2.1');
    expect(pkg.repository.url).toBe('https://github.com/DeepakV077/securetrail.git');
    expect(pkg.bin.securetrail).toBe('dist/cli.js');
    expect(pkg.files).toEqual(
      expect.arrayContaining(['dist/**/*.js', 'dist/**/*.d.ts', 'schemas/report.schema.json', 'README.md', 'LICENSE'])
    );
    expect(pkg.scripts.lint).toBe('tsc --noEmit');

    const verRes = spawnSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf-8' });
    expect(verRes.status).toBe(0);
    expect(verRes.stdout.trim()).toBe(pkg.version);
  });

  test('scan mode still writes a valid SARIF 2.1.0 file when findings trigger exit code 1', () => {
    const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m8-sarif-'));
    fs.writeFileSync(path.join(tmpDir, 'leak.ts'), `export const t = "${synthGh}";\n`);

    const res = spawnSync(
      process.execPath,
      [
        CLI_PATH,
        'scan',
        '.',
        '--secrets',
        '--no-dependencies',
        '--format',
        'sarif',
        '--output',
        'securetrail-results.sarif',
        '--overwrite',
        '--fail-on',
        'critical',
      ],
      { cwd: tmpDir, encoding: 'utf-8' }
    );

    expect(res.status).toBe(1);
    const sarifPath = path.join(tmpDir, 'securetrail-results.sarif');
    expect(fs.existsSync(sarifPath)).toBe(true);
    const sarifObj = JSON.parse(fs.readFileSync(sarifPath, 'utf-8'));
    expect(validateSarif210Structure(sarifObj)).toEqual({ valid: true, errors: [] });
    expect(sarifObj.runs[0].results.length).toBeGreaterThanOrEqual(1);
  });

  test('legacy check protects existing reports and validates generated SARIF', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-action-boundary-'));
    try {
      const output = 'existing.sarif';
      const reportPath = path.join(cwd, output);
      const validator = path.join(ROOT, 'scripts/validate-ci-sarif.js');
      const options = { cwd, encoding: 'utf-8' as const };
      const check = ['check', '--output', 'sarif', '--output-file', output, '--', '.'];
      expect(spawnSync(process.execPath, [validator, output], options).status).toBe(2);
      fs.writeFileSync(reportPath, '{"version":"2.1.0","runs":[]}');
      expect(spawnSync(process.execPath, [validator, output], options).status).toBe(2);
      expect(spawnSync(process.execPath, [CLI_PATH, ...check], options).status).toBe(2);
      expect(fs.readFileSync(reportPath, 'utf-8')).toBe('{"version":"2.1.0","runs":[]}');
      expect(spawnSync(process.execPath, [CLI_PATH, ...check.slice(0, -2), '--overwrite', '--', '.'], options).status).toBe(0);
      expect(spawnSync(process.execPath, [validator, output, '--schema'], options).status).toBe(0);
      const document = JSON.parse(fs.readFileSync(reportPath, 'utf-8'));
      document.runs[0].invalidSarifProperty = true;
      const malformed = JSON.stringify(document);
      fs.writeFileSync(reportPath, malformed);
      expect(spawnSync(process.execPath, [validator, output, '--schema'], options).status).toBe(2);

      fs.writeFileSync(path.join(cwd, '.securetrailrc.json'), '{"scanners":7}');
      const invalidConfig = spawnSync(process.execPath, [
        CLI_PATH, 'scan', '.', '--format', 'sarif', '--output', output, '--overwrite',
      ], options);
      expect(invalidConfig.status).toBe(2);
      expect(fs.readFileSync(reportPath, 'utf-8') === malformed).toBe(true);
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });

  test('strict dependency scans fail when advisory coverage is explicitly offline', () => {
    const args = [
      CLI_PATH, 'scan', '.', '--scanner', 'dependencies', '--ignore-project-config',
      '--offline', '--format', 'json', '--fail-on', 'critical',
    ];
    const options = { cwd: ROOT, encoding: 'utf-8' as const };
    const regular = spawnSync(process.execPath, args, options);
    const strict = spawnSync(process.execPath, [...args, '--fail-on-incomplete'], options);

    expect(regular.status).toBe(0);
    expect(strict.status).toBe(1);
    const report = JSON.parse(strict.stdout);
    expect(report.diagnostics).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: 'VULN_LOOKUP_OFFLINE' }),
    ]));
  });

  test('strict scan fails when a requested scanner is disabled by configuration', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-disabled-scanner-'));
    try {
      fs.writeFileSync(path.join(cwd, '.securetrailrc.json'), '{"sast":{"enabled":false}}');
      const args = [CLI_PATH, 'scan', '.', '--scanner', 'sast', '--format', 'json'];
      const options = { cwd, encoding: 'utf-8' as const };
      expect(spawnSync(process.execPath, args, options).status).toBe(0);
      const strict = spawnSync(process.execPath, [...args, '--fail-on-incomplete'], options);
      expect(strict.status).toBe(1);
      expect(JSON.parse(strict.stdout).diagnostics).toEqual(expect.arrayContaining([
        expect.objectContaining({ code: 'SAST_SCANNER_DISABLED' }),
      ]));
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });

  test('strict dependency scanning rejects disabled advisory lookups', () => {
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-disabled-advisories-'));
    try {
      fs.writeFileSync(path.join(cwd, 'package.json'), '{"name":"fixture","dependencies":{"ms":"2.1.3"}}');
      fs.writeFileSync(path.join(cwd, 'package-lock.json'), JSON.stringify({
        lockfileVersion: 3,
        packages: { '': { name: 'fixture', dependencies: { ms: '2.1.3' } }, 'node_modules/ms': { version: '2.1.3' } },
      }));
      fs.writeFileSync(path.join(cwd, '.securetrailrc.json'), '{"dependencies":{"vulnerabilityLookup":false}}');
      const args = [CLI_PATH, 'scan', '.', '--scanner', 'dependencies', '--format', 'json'];
      const options = { cwd, encoding: 'utf-8' as const };
      expect(spawnSync(process.execPath, args, options).status).toBe(0);
      const strict = spawnSync(process.execPath, [...args, '--fail-on-incomplete'], options);
      expect(strict.status).toBe(1);
      expect(JSON.parse(strict.stdout).diagnostics).toEqual(expect.arrayContaining([
        expect.objectContaining({ code: 'VULN_LOOKUP_DISABLED' }),
      ]));
    } finally {
      fs.rmSync(cwd, { recursive: true, force: true });
    }
  });
});
