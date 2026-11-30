import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { analyze } from '../../src/analyzer';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { findWorkspaceRoots } from '../../src/frameworks/detector';
import { parsePnpmLock } from '../../src/scanners/dependencies/parsers/pnpmLockParser';
import { createPathResolutionCache, readFileSafe, walkFilesSafe } from '../../src/utils/filesystem/safeFs';
import { buildSafeGitEnv, inspectGitContext } from '../../src/utils/git/gitContext';
import { scanGitHistory } from '../../src/scanners/secrets/detectors/gitHistoryScanner';

let fixture: string;
let root: string;

beforeEach(() => {
  fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-read-boundary-'));
  root = path.join(fixture, 'repo');
  fs.mkdirSync(root);
});

afterEach(() => fs.rmSync(fixture, { recursive: true, force: true }));

function fixtureGit(...args: string[]): string {
  return execFileSync('git', [
    '-c', 'user.name=SecureTrail Fixture', '-c', 'user.email=fixture@example.test',
    '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=disabled-hooks', ...args,
  ], { cwd: root, env: buildSafeGitEnv(), stdio: 'pipe', encoding: 'utf8' });
}

test('directory traversal discards entries collected after a parent replacement', async () => {
  const original = fs.promises.readdir;
  const directory = path.join(root, 'nested');
  const replacement = path.join(fixture, 'replacement');
  fs.mkdirSync(directory);
  fs.mkdirSync(replacement);
  fs.writeFileSync(path.join(replacement, 'unexpected.txt'), 'fixture');
  // Node's readdir overloads differ only by the options provided at runtime.
  const hooked = (async (dir: string, options: { withFileTypes: true }) => {
    if (path.basename(dir) === 'nested') {
      fs.renameSync(directory, path.join(fixture, 'original'));
      fs.symlinkSync(replacement, directory, 'junction');
    }
    return original(dir, options);
  }) as typeof original;
  const mock = jest.spyOn(fs.promises, 'readdir').mockImplementation(hooked);
  try {
    const result = await walkFilesSafe(root);
    expect(result.files).toEqual([]);
    expect(result.diagnostics).toContainEqual(expect.objectContaining({ file: 'nested', code: 'PATH_OUTSIDE_ROOT' }));
  } finally {
    mock.mockRestore();
  }
});

test('a cached parent path cannot authorize a replacement junction', () => {
  const parent = path.join(root, 'parent');
  const external = path.join(fixture, 'external');
  fs.mkdirSync(parent);
  fs.mkdirSync(external);
  fs.writeFileSync(path.join(parent, 'entry'), 'local');
  fs.writeFileSync(path.join(external, 'entry'), 'external');
  const cache = createPathResolutionCache();
  expect(readFileSafe('parent/entry', root, 16, cache).content).toBe('local');
  fs.renameSync(parent, path.join(root, 'old-parent'));
  fs.symlinkSync(external, parent, 'junction');
  expect(readFileSafe('parent/entry', root, 16, cache)).toMatchObject({
    ok: false, diagnostic: { code: 'PATH_OUTSIDE_ROOT' },
  });
});

test('a cached root cannot authorize reads after replacement by a junction', () => {
  const external = path.join(fixture, 'external-root');
  fs.mkdirSync(external);
  fs.writeFileSync(path.join(root, 'entry'), 'local');
  fs.writeFileSync(path.join(external, 'entry'), 'external');
  const cache = createPathResolutionCache();
  expect(readFileSafe('entry', root, 16, cache).content).toBe('local');
  fs.renameSync(root, path.join(fixture, 'moved-root'));
  fs.symlinkSync(external, root, 'junction');
  expect(readFileSafe('entry', root, 16, cache)).toMatchObject({
    ok: false, diagnostic: { code: 'PATH_OUTSIDE_ROOT' },
  });
});

test('linked Git worktrees retain tracked, ignored, and history coverage', async () => {
  fixtureGit('init');
  fs.writeFileSync(path.join(root, 'tracked.txt'), 'fixture');
  fs.writeFileSync(path.join(root, '.gitignore'), 'ignored.txt\n');
  fixtureGit('add', '.');
  fixtureGit('commit', '-m', 'Synthetic fixture');
  const linked = path.join(fixture, 'linked worktree');
  fixtureGit('worktree', 'add', '--detach', linked, 'HEAD');
  fs.writeFileSync(path.join(linked, 'ignored.txt'), 'fixture');
  const status = await inspectGitContext(linked, ['tracked.txt', 'ignored.txt', 'unknown.txt']);
  expect(status.warnings).toEqual([]);
  expect(status.getStatus('tracked.txt')).toBe('tracked');
  expect(status.getStatus('ignored.txt')).toBe('ignored');
  expect(status.getStatus('unknown.txt')).toBe('untracked');
  expect(await scanGitHistory(linked)).toMatchObject({ partial: false, diagnostics: [] });
  const admin = path.join(root, '.git', 'worktrees', fs.readdirSync(path.join(root, '.git', 'worktrees'))[0]);
  fs.writeFileSync(path.join(admin, 'commondir'), fixture);
  expect((await inspectGitContext(linked, ['tracked.txt'])).getStatus('tracked.txt')).toBe('unknown');
  expect(await scanGitHistory(linked)).toMatchObject({ partial: true });
});

test('canonical Git root aliases preserve tracked, ignored, and untracked status', async () => {
  fixtureGit('init');
  fs.writeFileSync(path.join(root, '.gitignore'), 'ignored.env\n');
  fs.writeFileSync(path.join(root, 'tracked.env'), 'fixture=tracked\n');
  fs.writeFileSync(path.join(root, 'ignored.env'), 'fixture=ignored\n');
  fs.writeFileSync(path.join(root, 'untracked.env'), 'fixture=untracked\n');
  fixtureGit('add', '.gitignore', 'tracked.env');
  fixtureGit('commit', '-m', 'Synthetic fixture');

  const alias = path.join(fixture, 'repo-alias');
  fs.symlinkSync(root, alias, process.platform === 'win32' ? 'junction' : 'dir');
  const status = await inspectGitContext(alias, ['tracked.env', 'ignored.env', 'untracked.env']);
  expect(status.warnings).toEqual([]);
  expect(status.getStatus('tracked.env')).toBe('tracked');
  expect(status.getStatus('ignored.env')).toBe('ignored');
  expect(status.getStatus('untracked.env')).toBe('untracked');
});

test('partial-clone history reports missing objects without using the configured remote', async () => {
  fixtureGit('init');
  fs.writeFileSync(path.join(root, 'tracked.txt'), 'local-only fixture');
  fixtureGit('add', 'tracked.txt');
  fixtureGit('commit', '-m', 'Synthetic fixture');
  const blob = fixtureGit('rev-parse', 'HEAD:tracked.txt').trim();
  fs.renameSync(path.join(root, '.git', 'objects', blob.slice(0, 2), blob.slice(2)), path.join(fixture, 'missing-blob'));
  fixtureGit('config', 'core.repositoryformatversion', '1');
  fixtureGit('config', 'extensions.partialClone', 'origin');
  fixtureGit('config', 'remote.origin.promisor', 'true');
  fixtureGit('config', 'remote.origin.url', 'https://127.0.0.1:1/synthetic.git');

  const result = await scanGitHistory(root);
  expect(result.partial).toBe(true);
  expect(result.diagnostics).toEqual([expect.objectContaining({ code: 'GIT_HISTORY_SCAN_FAILED' })]);
  expect(result.diagnostics[0].message).not.toMatch(/transport|127\.0\.0\.1|connect/i);
});

test.each(['pointer', 'multiline pointer', 'junction', 'common pointer', 'include', 'alternates', 'object junction'])(
  'rejects %s Git metadata before spawning Git',
  async (layout) => {
    const marker = path.join(root, '.git');
    const external = path.join(fixture, 'external');
    fs.mkdirSync(external);
    if (layout === 'pointer' || layout === 'multiline pointer') {
      fs.writeFileSync(marker, `gitdir: ${external}\n${layout === 'multiline pointer' ? 'extra\n' : ''}`);
    } else if (layout === 'junction') {
      fs.symlinkSync(external, marker, 'junction');
    } else {
      fs.mkdirSync(marker);
      if (layout === 'common pointer') fs.writeFileSync(path.join(marker, 'commondir'), external);
      if (layout === 'include') fs.writeFileSync(path.join(marker, 'config'), '[include]\npath = ../external/config\n');
      if (layout === 'alternates') {
        fs.mkdirSync(path.join(marker, 'objects', 'info'), { recursive: true });
        fs.writeFileSync(path.join(marker, 'objects', 'info', 'alternates'), external);
      }
      if (layout === 'object junction') {
        fs.mkdirSync(path.join(marker, 'objects'));
        fs.symlinkSync(external, path.join(marker, 'objects', 'ab'), 'junction');
      }
    }
    const status = await inspectGitContext(root, ['fixture.txt']);
    expect(status.getStatus('fixture.txt')).toBe('unknown');
    expect(status.warnings).toEqual([expect.stringMatching(/trust validation/)]);
    expect(await scanGitHistory(root)).toMatchObject({
      partial: true, diagnostics: [{ code: 'GIT_METADATA_UNTRUSTED' }],
    });
  },
);

test('pnpm lock parser distinguishes invalid version YAML and unsupported inventory shapes from empty maps', () => {
  const status = (contents: string) => parsePnpmLock(contents, 'pnpm-lock.yaml', 'pnpm-lock.yaml');
  expect(status("lockfileVersion: '9.0")).toMatchObject({ malformed: true });
  expect(status("lockfileVersion: '9.0'\npackages: []")).toMatchObject({ unsupported: true });
  expect(status("lockfileVersion: '9.0' # comment\npackages: {}").packages).toEqual([]);
  expect(status("lockfileVersion: '9.0'\npackages: # comment\n  foo@1.2.3:\n    resolution: {}").packages)
    .toHaveLength(1);
});

test('implicit config rejects an external directory link while explicit external config is bounded', () => {
  const external = path.join(fixture, 'external');
  fs.mkdirSync(external);
  const externalConfig = path.join(external, 'config.json');
  fs.writeFileSync(externalConfig, '{"maxFiles":42}');
  fs.symlinkSync(external, path.join(root, '.securetrailrc.json'), 'junction');
  expect(() => loadScanConfig(root)).toThrow(/PATH_OUTSIDE_ROOT/);
  expect(loadScanConfig(root, { configPath: externalConfig, ignoreProjectConfig: true }).maxFiles).toBe(42);
  fs.writeFileSync(externalConfig, Buffer.alloc(1024 * 1024 + 1, 32));
  expect(() => loadScanConfig(root, { configPath: externalConfig })).toThrow(/FILE_TOO_LARGE/);
});

test('config rejects excessive nesting and avoids echoing malformed JSON', () => {
  const config = path.join(root, '.securetrailrc.json');
  fs.writeFileSync(config, '{"unknown":' + '['.repeat(40) + '0' + ']'.repeat(40) + '}');
  expect(() => loadScanConfig(root)).toThrow(/nesting exceeds 32 levels/);
  fs.writeFileSync(config, '{"value":synthetic-canary-for-invalid-json}');
  expect(() => loadScanConfig(root)).toThrow(/^Invalid JSON in config file\.$/);
  fs.writeFileSync(config, Buffer.from([0xff, 0xfe, 0x7b]));
  expect(() => loadScanConfig(root)).toThrow(/UNSUPPORTED_ENCODING/);
  fs.writeFileSync(config, Buffer.concat([Buffer.from('{"include":["'), Buffer.from([0xff]), Buffer.from('"]}')]));
  expect(() => loadScanConfig(root)).toThrow(/UNSUPPORTED_ENCODING/);
});

test('rejects an oversized repository ignore file unless project config is ignored', () => {
  fs.writeFileSync(path.join(root, '.securetrailignore'), Buffer.alloc(1024 * 1024 + 1, 32));
  expect(() => loadScanConfig(root)).toThrow(/FILE_TOO_LARGE/);
  expect(loadScanConfig(root, { ignoreProjectConfig: true }).include).toBeUndefined();
});

test('legacy discovery rejects traversal and junction workspaces and bounds automatic env reads', async () => {
  const external = path.join(fixture, 'external');
  fs.mkdirSync(path.join(external, 'external-app'), { recursive: true });
  fs.mkdirSync(path.join(root, 'apps', 'local-app'), { recursive: true });
  fs.symlinkSync(external, path.join(root, 'aliased'), 'junction');
  fs.writeFileSync(path.join(root, 'package.json'), '{"workspaces":["../external/*","aliased/*","apps/*"]}');
  expect(findWorkspaceRoots(root).map(dir => path.basename(dir))).toEqual(['local-app']);
  fs.writeFileSync(path.join(root, '.env'), Buffer.alloc(1024 * 1024 + 1, 32));
  await expect(analyze({ root })).rejects.toMatchObject({ code: 'FILE_TOO_LARGE' });
});
