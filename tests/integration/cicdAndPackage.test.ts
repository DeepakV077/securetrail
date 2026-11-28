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
  });

  test('.github/workflows/securetrail.yml enforces least-privilege permissions and fork-safe upload', () => {
    const wf = fs.readFileSync(path.join(ROOT, '.github/workflows/securetrail.yml'), 'utf-8');
    expect(wf).toContain('contents: read');
    expect(wf).toContain('security-events: write');
    expect(wf).toContain('github/codeql-action/upload-sarif@v4');
    expect(wf).toContain('github.event.pull_request.head.repo.full_name == github.repository');
    expect(wf).not.toContain('continue-on-error: true');
    expect(wf).not.toContain('|| true');
  });

  test('package.json metadata and CLI version are aligned', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf-8'));
    expect(pkg.name).toBe('securetrail');
    expect(pkg.version).toBe('1.1.0');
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
});
