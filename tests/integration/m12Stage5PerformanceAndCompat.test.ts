// tests/integration/m12Stage5PerformanceAndCompat.test.ts
// M12 Stage 5: Performance, Resource Safety, Traversal Cancellation & Real-World Compatibility

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry, ScanEngine } from '../../src/core';
import { resolveCanonicalPath, walkFilesSafe } from '../../src/utils/filesystem/safeFs';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-m12-s5-'));
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(dir, name);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, 'utf8');
  }
  return dir;
}

describe('M12 Stage 5: Performance & Real-World Compatibility', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  test('CLI rejects genuinely unknown commands with exit code 2 while preserving check and path invocation', () => {
    const dir = makeTempDir({
      '.env': 'PORT=3000\n',
      'index.js': 'console.log(process.env.PORT);\n',
    });
    tempDirs.push(dir);

    const bogus = spawnSync(process.execPath, [CLI_PATH, 'unknown-cmd'], {
      cwd: dir,
      encoding: 'utf8',
    });
    expect(bogus.status).toBe(2);
    expect(bogus.stderr).toContain('UNKNOWN_COMMAND');

    const checkCmd = spawnSync(process.execPath, [CLI_PATH, 'check', '.', '--output', 'json'], {
      cwd: dir,
      encoding: 'utf8',
    });
    expect(checkCmd.status).toBe(0);

    const pathDefault = spawnSync(process.execPath, [CLI_PATH, '.', '--output', 'json'], {
      cwd: dir,
      encoding: 'utf8',
    });
    expect(pathDefault.status).toBe(0);
  });

  test('walkFilesSafe supports cooperative AbortSignal cancellation and precompiled include overrides', async () => {
    const files: Record<string, string> = {
      'dist/app.min.js': 'console.log(1);',
      'dist/keep.js': 'export const keep = true;',
      '.next/server/page.js': 'export default function() {}',
      'assets/logo.png': 'PNG_PLACEHOLDER',
      'src/bundle.min.js': 'var a=1;',
      'src/app.ts': 'export const a = 1;',
    };
    const root = makeTempDir(files);
    tempDirs.push(root);

    // Precompiled include override keeps src/bundle.min.js while other generated artifacts are still skipped
    const walkRes = await walkFilesSafe(root, {
      excludeDirs: ['dist', '.next'],
      include: ['src/bundle.min.js'],
    });
    const canonicalRoot = resolveCanonicalPath(root);
    const rels = walkRes.files.map((f) => path.relative(canonicalRoot, f).replace(/\\/g, '/')).sort();
    expect(rels).toEqual(['src/app.ts', 'src/bundle.min.js']);
    expect(walkRes.diagnostics.some((d) => d.code === 'GENERATED_FILE_SKIPPED')).toBe(false);

    // Without include override, src/bundle.min.js is skipped as a generated artifact
    const walkDefault = await walkFilesSafe(root, {
      excludeDirs: ['dist', '.next'],
    });
    expect(walkDefault.diagnostics.some((d) => d.code === 'GENERATED_FILE_SKIPPED')).toBe(true);

    // Pre-aborted signal stops traversal immediately
    const ac = new AbortController();
    ac.abort();
    const abortedRes = await walkFilesSafe(root, { abortSignal: ac.signal });
    expect(abortedRes.files).toHaveLength(0);
  });

  test('Real-world mixed frontend/backend monorepo with generated dirs scans cleanly offline', async () => {
    const files: Record<string, string> = {
      'package.json': JSON.stringify({ name: 'real-mono', private: true, workspaces: ['apps/*', 'packages/*'] }),
      'package-lock.json': JSON.stringify({
        name: 'real-mono',
        lockfileVersion: 3,
        packages: {
          '': { name: 'real-mono' },
          'node_modules/ms': { version: '2.1.3', integrity: 'sha512-xyz' },
        },
      }),
      '.gitignore': '.env\nnode_modules\n.next\ndist\n',
      'apps/web/package.json': JSON.stringify({ name: '@mono/web', dependencies: { ms: '^2.1.3' } }),
      'apps/web/.next/static/chunk.js': '/* generated */',
      'apps/web/src/index.tsx': 'export const ok = process.env.NEXT_PUBLIC_APP_NAME || "app";\n',
      'apps/api/package.json': JSON.stringify({ name: '@mono/api', dependencies: { ms: '^2.1.3' } }),
      'apps/api/dist/server.js': '/* compiled */',
      'apps/api/src/server.ts': 'export const port = process.env.PORT || 3000;\n',
      'packages/shared/package.json': JSON.stringify({ name: '@mono/shared', dependencies: { ms: '^2.1.3' } }),
      'packages/shared/src/util.ts': 'export const sum = (a: number, b: number) => a + b;\n',
    };
    const root = makeTempDir(files);
    tempDirs.push(root);

    const engine = new ScanEngine(createDefaultScannerRegistry());
    const report = await engine.run({
      root,
      scanners: ['secrets', 'environment', 'dependencies', 'sast'],
      offline: true,
      risk: true,
    });

    expect(report.overallStatus).toBe('success');
    expect(report.findings.filter((f) => f.ruleId === 'DEP-007')).toHaveLength(0);
    expect(report.riskAssessment?.status).toBe('success');
  });
});
