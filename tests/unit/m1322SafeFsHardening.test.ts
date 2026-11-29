import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readFileSafe } from '../../src/utils/filesystem/safeFs';

const rawFs = require('fs') as typeof fs;

describe('M13.2.2 — Filesystem Security Hardening (readFileSafe)', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    jest.restoreAllMocks();
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  it('rejects directories passed to readFileSafe as non-regular files', () => {
    const root = makeRepo('st-m1322-dir-');
    fs.mkdirSync(path.join(root, 'subdir'));

    const res = readFileSafe('subdir', root);
    expect(res.ok).toBe(false);
    expect(res.diagnostic?.code).toBe('READ_ERROR');
    expect(res.diagnostic?.message).toMatch(/non-regular/i);
  });

  it('rejects FIFO named pipes without blocking on POSIX', () => {
    if (process.platform === 'win32') return;
    const root = makeRepo('st-m1322-fifo-');
    const fifoPath = path.join(root, 'pipe.txt');
    execFileSync('mkfifo', [fifoPath], { timeout: 2000 });

    const res = readFileSafe('pipe.txt', root);
    expect(res.ok).toBe(false);
    expect(res.diagnostic?.code).toBe('READ_ERROR');
  }, 5000);

  it('rejects symlink escapes outside root with PATH_OUTSIDE_ROOT', () => {
    const base = makeRepo('st-m1322-sym-');
    const repo = path.join(base, 'repo');
    const outside = path.join(base, 'outside');
    fs.mkdirSync(repo);
    fs.mkdirSync(outside);
    const outsideFile = path.join(outside, 'secret.txt');
    fs.writeFileSync(outsideFile, 'SECRET=1\n');

    let linked = true;
    try {
      fs.symlinkSync(outsideFile, path.join(repo, 'escape.txt'));
    } catch {
      linked = false;
    }

    if (linked) {
      const res = readFileSafe('escape.txt', repo);
      expect(res.ok).toBe(false);
      expect(res.diagnostic?.code).toBe('PATH_OUTSIDE_ROOT');
    }

    const directEscape = readFileSafe(outsideFile, repo);
    expect(directEscape.ok).toBe(false);
    expect(directEscape.diagnostic?.code).toBe('PATH_OUTSIDE_ROOT');
  });

  it('detects file identity replacement (dev/ino TOCTOU mismatch) and closes descriptor', () => {
    const root = makeRepo('st-m1322-toctou-');
    fs.writeFileSync(path.join(root, 'target.txt'), 'hello world\n');

    const closeSpy = jest.spyOn(rawFs, 'closeSync');
    const realLstat = rawFs.lstatSync(path.join(root, 'target.txt'));
    jest.spyOn(rawFs, 'lstatSync').mockReturnValue({
      ...realLstat,
      isSymbolicLink: () => false,
      isFile: () => true,
      dev: 1,
      ino: 100,
      size: 12,
    } as fs.Stats);
    jest.spyOn(rawFs, 'fstatSync').mockReturnValue({
      ...realLstat,
      isFile: () => true,
      dev: 1,
      ino: 200,
      size: 12,
    } as fs.Stats);

    const res = readFileSafe('target.txt', root);
    expect(res.ok).toBe(false);
    expect(res.diagnostic?.code).toBe('READ_ERROR');
    expect(res.diagnostic?.message).toMatch(/TOCTOU/i);
    expect(closeSpy).toHaveBeenCalledTimes(1);
  });

  it('enforces bounded reads when file grows mid-read and closes descriptor', () => {
    const root = makeRepo('st-m1322-grow-');
    fs.writeFileSync(path.join(root, 'grow.txt'), 'a'.repeat(50));

    const closeSpy = jest.spyOn(rawFs, 'closeSync');
    const realStat = rawFs.lstatSync(path.join(root, 'grow.txt'));
    jest.spyOn(rawFs, 'lstatSync').mockReturnValue({
      ...realStat,
      isSymbolicLink: () => false,
      isFile: () => true,
      size: 10,
    } as fs.Stats);
    jest.spyOn(rawFs, 'fstatSync').mockReturnValue({
      ...realStat,
      isFile: () => true,
      size: 10,
    } as fs.Stats);

    const res = readFileSafe('grow.txt', root, 20);
    expect(res.ok).toBe(false);
    expect(res.diagnostic?.code).toBe('FILE_TOO_LARGE');
    expect(closeSpy).toHaveBeenCalledTimes(1);
  });

  it('always closes opened file descriptors on success and error paths', () => {
    const root = makeRepo('st-m1322-fd-');
    fs.writeFileSync(path.join(root, 'good.txt'), 'const ok = true;\n');
    fs.writeFileSync(path.join(root, 'bin.txt'), Buffer.from([0x00, 0x01, 0x02, 0x03]));

    const openSpy = jest.spyOn(rawFs, 'openSync');
    const closeSpy = jest.spyOn(rawFs, 'closeSync');

    const okRes = readFileSafe('good.txt', root);
    expect(okRes.ok).toBe(true);

    const binRes = readFileSafe('bin.txt', root);
    expect(binRes.ok).toBe(false);
    expect(binRes.diagnostic?.code).toBe('BINARY_FILE_SKIPPED');

    expect(openSpy).toHaveBeenCalledTimes(2);
    expect(closeSpy).toHaveBeenCalledTimes(2);
  });
});
