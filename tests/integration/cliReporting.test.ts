// tests/integration/cliReporting.test.ts
import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { validateJsonReportStructure } from '../../src/reporting/reporters/json/jsonReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-cli-m7-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('M7 Stage 7: CLI Reporting Integration', () => {
  const synthGh = 'ghp_' + 'k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d';

  test('supports terminal, json, and sarif stdout formats cleanly with secret redaction', () => {
    const cwd = createTempRepo({
      '.gitignore': '.env*\n',
      'src/app.ts': `export const token = "${synthGh}";\n`,
    });

    const termRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'terminal', '--no-color', '--fail-on', 'critical'],
      { cwd, encoding: 'utf-8' }
    );
    expect(termRes.status).toBe(1); // critical finding triggers exit code 1
    expect(termRes.stdout).toContain('SECURETRAIL');
    expect(termRes.stdout).not.toContain(synthGh);

    const jsonRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'json', '--risk'],
      { cwd, encoding: 'utf-8' }
    );
    expect(jsonRes.status).toBe(1);
    const parsedJson = JSON.parse(jsonRes.stdout);
    expect(validateJsonReportStructure(parsedJson)).toEqual({ valid: true, errors: [] });
    expect(parsedJson.riskAssessment).not.toBeNull();
    expect(jsonRes.stdout).not.toContain(synthGh);

    const sarifRes = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'sarif'],
      { cwd, encoding: 'utf-8' }
    );
    expect(sarifRes.status).toBe(1);
    const parsedSarif = JSON.parse(sarifRes.stdout);
    expect(validateSarif210Structure(parsedSarif)).toEqual({ valid: true, errors: [] });
    expect(sarifRes.stdout).not.toContain(synthGh);
  });

  test('writes JSON/SARIF to file safely, blocks overwrite/traversal, and allows explicit --overwrite', () => {
    const cwd = createTempRepo({
      'src/safe.ts': 'export const ok = 1;\n',
    });

    const writeSarif = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'sarif', '--output', 'out.sarif'],
      { cwd, encoding: 'utf-8' }
    );
    expect(writeSarif.status).toBe(0);
    expect(fs.existsSync(path.join(cwd, 'out.sarif'))).toBe(true);
    expect(validateSarif210Structure(JSON.parse(fs.readFileSync(path.join(cwd, 'out.sarif'), 'utf-8'))).valid).toBe(true);

    // Existing file protection -> exit code 2 on stderr
    const blockedOverwrite = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'sarif', '--output', 'out.sarif'],
      { cwd, encoding: 'utf-8' }
    );
    expect(blockedOverwrite.status).toBe(2);
    expect(blockedOverwrite.stderr).toContain('FILE_EXISTS');

    // Explicit --overwrite -> exit code 0
    const allowedOverwrite = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'sarif', '--output', 'out.sarif', '--overwrite'],
      { cwd, encoding: 'utf-8' }
    );
    expect(allowedOverwrite.status).toBe(0);

    // Path traversal rejected -> exit code 2
    const traversal = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--secrets', '--no-dependencies', '--format', 'json', '--output', '../escape.json'],
      { cwd, encoding: 'utf-8' }
    );
    expect(traversal.status).toBe(2);
    expect(traversal.stderr).toContain('PATH_TRAVERSAL');

    // Invalid format -> exit code 2
    const badFormat = spawnSync(
      process.execPath,
      [CLI_PATH, 'scan', '.', '--format', 'xml'],
      { cwd, encoding: 'utf-8' }
    );
    expect(badFormat.status).toBe(2);
    expect(badFormat.stderr).toContain('UNSUPPORTED_FORMAT');
  });

  test('preserves legacy check, list, and risk commands', () => {
    const cwd = createTempRepo({
      '.env': 'API_KEY=abc\n',
      'src/app.js': 'const k = process.env.API_KEY;\n',
    });

    const checkOut = execFileSync(process.execPath, [CLI_PATH, 'check', '.', '--output', 'json'], {
      cwd,
      encoding: 'utf-8',
    });
    expect(JSON.parse(checkOut).summary.healthy).toBe(1);

    const listOut = execFileSync(process.execPath, [CLI_PATH, 'list', '.'], {
      cwd,
      encoding: 'utf-8',
    });
    expect(listOut).toContain('API_KEY');

    const riskOut = execFileSync(
      process.execPath,
      [CLI_PATH, 'risk', '.', '--no-dependencies', '--format', 'json', '--min-priority', 'P2'],
      { cwd, encoding: 'utf-8' }
    );
    const parsedRisk = JSON.parse(riskOut);
    expect(validateJsonReportStructure(parsedRisk).valid).toBe(true);
    expect(parsedRisk.riskAssessment).not.toBeNull();
  });
});
