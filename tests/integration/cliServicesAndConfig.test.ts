// tests/integration/cliServicesAndConfig.test.ts
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  createDefaultScannerRegistry,
  listRegisteredServices,
  redactConfigObject,
} from '../../src/core';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function createTempDir(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m8-s2-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('M8 Stage 2: Default Registry, Services & Config CLI', () => {
  test('createDefaultScannerRegistry registers all 4 scanners independently without duplicates', () => {
    const r1 = createDefaultScannerRegistry();
    const r2 = createDefaultScannerRegistry();
    expect(r1).not.toBe(r2);

    const ids = r1.list().map((s) => s.id).sort();
    expect(ids).toEqual(['dependencies', 'environment', 'sast', 'secrets']);

    const inventory = listRegisteredServices(r1);
    expect(inventory.scanners).toHaveLength(4);
    expect(inventory.intelligenceEngines).toHaveLength(1);
    expect(inventory.intelligenceEngines[0].id).toBe('risk');
  });

  test('redactConfigObject redacts nested sensitive keys, arrays, and circular refs without mutating original', () => {
    const original: Record<string, unknown> = {
      scanners: ['secrets', 'environment'],
      concurrency: 4,
      nested: {
        apiKey: 'secret-api-key-value',
        PASSWORD: 'my-password',
        items: [{ clientToken: 'tok_123456' }, { label: 'safe-label' }],
      },
      allowlist: ['ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d'],
    };
    original.self = original;

    const redacted = redactConfigObject(original) as Record<string, unknown>;
    expect(original.nested).toBeDefined();
    expect((original.nested as Record<string, unknown>).apiKey).toBe('secret-api-key-value'); // Original untouched

    const rNested = redacted.nested as Record<string, unknown>;
    expect(rNested.apiKey).toBe('[REDACTED]');
    expect(rNested.PASSWORD).toBe('[REDACTED]');
    expect((rNested.items as Array<Record<string, unknown>>)[0].clientToken).toBe('[REDACTED]');
    expect((rNested.items as Array<Record<string, unknown>>)[1].label).toBe('safe-label');
    expect(redacted.allowlist).toEqual(['[REDACTED]']);
    expect(redacted.self).toBe('[Circular]');
    expect(redacted.concurrency).toBe(4);
  });

  test('securetrail services supports terminal and json output and rejects invalid format', () => {
    const term = spawnSync(process.execPath, [CLI_PATH, 'services'], { encoding: 'utf-8' });
    expect(term.status).toBe(0);
    expect(term.stdout).toContain('SecureTrail Security Services');
    expect(term.stdout).toContain('secrets');
    expect(term.stdout).toContain('environment');
    expect(term.stdout).toContain('dependencies');
    expect(term.stdout).toContain('sast');
    expect(term.stdout).toContain('risk');

    const json = spawnSync(process.execPath, [CLI_PATH, 'services', '--format', 'json'], {
      encoding: 'utf-8',
    });
    expect(json.status).toBe(0);
    const parsed = JSON.parse(json.stdout);
    expect(parsed.scanners.map((s: { id: string }) => s.id)).toEqual([
      'dependencies',
      'environment',
      'sast',
      'secrets',
    ]);
    expect(parsed.intelligenceEngines).toHaveLength(1);

    const bad = spawnSync(process.execPath, [CLI_PATH, 'services', '--format', 'xml'], {
      encoding: 'utf-8',
    });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain('UNSUPPORTED_FORMAT');
  });

  test('securetrail config validate handles valid, default, malformed, and invalid-bound configs', () => {
    const validDir = createTempDir({
      'securetrail.config.json': JSON.stringify({
        scanners: ['secrets', 'environment'],
        dependencies: { timeoutMs: 5000, maxConcurrency: 4 },
      }),
    });

    const ok = spawnSync(
      process.execPath,
      [CLI_PATH, 'config', 'validate', validDir, '--config', 'securetrail.config.json'],
      { encoding: 'utf-8' }
    );
    expect(ok.status).toBe(0);
    expect(ok.stdout).toContain('Status: VALID');

    const badJsonDir = createTempDir({
      '.securetrailrc.json': '{ invalid json',
    });
    const badJson = spawnSync(process.execPath, [CLI_PATH, 'config', 'validate', badJsonDir], {
      encoding: 'utf-8',
    });
    expect(badJson.status).toBe(2);
    expect(badJson.stderr).toContain('Status: INVALID');

    const badBoundsDir = createTempDir({
      '.securetrailrc.json': JSON.stringify({ dependencies: { timeoutMs: 9999999 } }),
    });
    const badBounds = spawnSync(process.execPath, [CLI_PATH, 'config', 'validate', badBoundsDir], {
      encoding: 'utf-8',
    });
    expect(badBounds.status).toBe(2);
    expect(badBounds.stderr).toContain('timeoutMs');

    const missingExplicit = spawnSync(
      process.execPath,
      [CLI_PATH, 'config', 'validate', validDir, '-c', 'does-not-exist.json'],
      { encoding: 'utf-8' }
    );
    expect(missingExplicit.status).toBe(2);
  });

  test('securetrail config show outputs redacted effective configuration', () => {
    const dir = createTempDir({
      '.securetrailrc.json': JSON.stringify({
        allowlist: ['ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d'],
        environment: { sensitiveVarNames: ['INTERNAL_ADMIN_SECRET'] },
        risk: { enabled: true },
      }),
    });

    const res = spawnSync(process.execPath, [CLI_PATH, 'config', 'show', dir], {
      encoding: 'utf-8',
    });
    expect(res.status).toBe(0);
    expect(res.stdout).not.toContain('ghp_k9mP2xQ8vL4nR7wZ1jF5hC3bN6yT0pA9qE2d');
    expect(res.stdout).not.toContain('INTERNAL_ADMIN_SECRET');
    const parsed = JSON.parse(res.stdout);
    expect(parsed.allowlist).toEqual(['[REDACTED]']);
    expect(parsed.risk.enabled).toBe(true);
  });
});
