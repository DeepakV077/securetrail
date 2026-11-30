import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PathBoundaryError } from '../../src/core/errors/scanErrors';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { fileIdentity } from '../../src/core/engine/fileCoverage';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { normalizeRelativePath } from '../../src/core/findings/fingerprint';
import { discoverProjects } from '../../src/core/workspace/projectDiscovery';
import { SecretScanner } from '../../src/scanners/secrets/scanner';
import {
  compareCanonicalPaths,
  createPathResolutionCache,
  readFileSafe,
  resolveCanonicalPath,
  resolveWithinRoot,
  walkFilesSafe,
} from '../../src/utils/filesystem/safeFs';

describe('M12.3.2 — Canonical Root & Symlink Containment', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeTempDir(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function createDirAlias(targetDir: string, aliasPath: string): boolean {
    try {
      const type = process.platform === 'win32' ? 'junction' : 'dir';
      fs.symlinkSync(targetDir, aliasPath, type);
      return true;
    } catch {
      return false;
    }
  }

  it('compares synthetic Windows canonical spellings by path segments', () => {
    const root = 'D:\\a\\securetrail';
    const extendedTarget = '\\\\?\\d:\\a\\securetrail\\src\\index.ts';
    const inside = compareCanonicalPaths(root, extendedTarget, 'win32');
    expect(inside).toEqual({
      canonicalRoot: 'D:\\a\\securetrail',
      canonicalTarget: 'D:\\a\\securetrail\\src\\index.ts',
      relativePath: 'src\\index.ts',
      boundaryReason: 'within-root',
      isWithinRoot: true,
    });

    const dotDotName = compareCanonicalPaths(root, 'd:\\a\\securetrail\\..notes', 'win32');
    expect(dotDotName).toMatchObject({
      relativePath: '..notes', boundaryReason: 'within-root', isWithinRoot: true,
    });

    const traversal = compareCanonicalPaths(root, 'D:\\a\\outside\\secret.txt', 'win32');
    expect(traversal).toMatchObject({
      relativePath: '..\\outside\\secret.txt',
      boundaryReason: 'parent-traversal',
      isWithinRoot: false,
    });

    const differentDrive = compareCanonicalPaths(root, 'E:\\secret.txt', 'win32');
    expect(differentDrive).toMatchObject({ boundaryReason: 'different-root', isWithinRoot: false });
  });

  it('reads in-root files through Windows drive-case and extended-length aliases', () => {
    const root = makeTempDir('securetrail-m1232-winpath-');
    const file = path.join(root, 'inside.txt');
    fs.writeFileSync(file, 'synthetic=inside\n');
    if (process.platform === 'win32') {
      const driveCaseRoot = root.replace(/^([A-Za-z]):/, (_match, drive: string) => `${drive.toLowerCase()}:`);
      const extendedRoot = root.replace(/^([A-Za-z]):/, (_match, drive: string) => `\\\\?\\${drive.toLowerCase()}:`);
      expect(readFileSafe(path.join(driveCaseRoot, 'inside.txt'), root).content).toBe('synthetic=inside\n');
      expect(readFileSafe(path.join(extendedRoot, 'inside.txt'), root).content).toBe('synthetic=inside\n');
    } else {
      expect(readFileSafe(file, root).content).toBe('synthetic=inside\n');
    }
  });

  it('accepts a legitimate in-root filename beginning with two dots', () => {
    const root = makeTempDir('securetrail-m1232-dotdot-');
    const fileName = '..notes.txt';
    fs.writeFileSync(path.join(root, fileName), 'synthetic=ok\n');
    expect(resolveWithinRoot(root, fileName)).toBe(path.join(resolveCanonicalPath(root), fileName));
    expect(readFileSafe(fileName, root).content).toBe('synthetic=ok\n');
    expect(() => resolveWithinRoot(root, '../outside.txt')).toThrow(PathBoundaryError);
  });

  it('keeps walkFilesSafe, discoverProjects, and readFileSafe consistent across symlinked root aliases (macOS /var -> /private/var pattern)', async () => {
    const base = makeTempDir('securetrail-m1232-alias-');
    const canonicalTarget = path.join(base, 'real-repo');
    const aliasRoot = path.join(base, 'alias-repo');
    const outsideDir = path.join(base, 'outside');

    fs.mkdirSync(path.join(canonicalTarget, 'backend', 'src'), { recursive: true });
    fs.mkdirSync(path.join(canonicalTarget, 'frontend', 'src'), { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    fs.writeFileSync(path.join(canonicalTarget, 'package.json'), JSON.stringify({ name: 'mono', workspaces: ['backend', 'frontend'] }));
    fs.writeFileSync(path.join(canonicalTarget, 'backend', 'package.json'), JSON.stringify({ name: 'backend' }));
    fs.writeFileSync(path.join(canonicalTarget, 'frontend', 'package.json'), JSON.stringify({ name: 'frontend' }));
    fs.writeFileSync(path.join(canonicalTarget, 'backend', 'src', 'index.ts'), 'export const port = process.env.PORT;\n');
    fs.writeFileSync(path.join(canonicalTarget, 'backend', '.env'), 'PORT=3000\n');
    fs.writeFileSync(path.join(canonicalTarget, 'frontend', 'src', 'app.ts'), 'export const ui = true;\n');
    fs.writeFileSync(path.join(canonicalTarget, '.securetrailignore'), 'ignored.ts\n');
    fs.writeFileSync(path.join(canonicalTarget, 'ignored.ts'), 'export const ignored = true;\n');
    fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'TOP_SECRET=1\n');

    const created = createDirAlias(canonicalTarget, aliasRoot);
    if (!created) {
      if (process.platform !== 'win32') {
        throw new Error('Expected directory symlink creation to succeed on POSIX');
      }
      // Windows sandbox may disallow junctions (EPERM); still verify canonical workflow on canonicalTarget
      const walkDirect = await walkFilesSafe(canonicalTarget, { excludeDirs: ['node_modules'] });
      const scopesDirect = discoverProjects(canonicalTarget, walkDirect.files);
      expect(scopesDirect.map((s) => s.relRoot)).toEqual(['.', 'backend', 'frontend']);
      return;
    }

    const resolvedCanonical = resolveCanonicalPath(aliasRoot);
    expect(resolvedCanonical).toBe(resolveCanonicalPath(canonicalTarget));

    // Walk using aliasRoot with explicit excludeDirs; verify walkFilesSafe honors its arguments
    const walk = await walkFilesSafe(aliasRoot, { excludeDirs: ['node_modules', 'ignored.ts'] });
    expect(walk.excludedFilesCount).toBe(1);
    expect(walk.files.every((f) => !f.endsWith('ignored.ts'))).toBe(true);

    const scopesFromAlias = discoverProjects(aliasRoot, walk.files);
    const scopesFromCanonical = discoverProjects(resolvedCanonical, walk.files);

    expect(scopesFromAlias.map((s) => s.relRoot)).toEqual(['backend', 'frontend']);
    expect(scopesFromCanonical.map((s) => s.relRoot)).toEqual(['backend', 'frontend']);
    for (const s of scopesFromAlias) {
      expect(s.relRoot).not.toContain('..');
    }

    // Mix alias and canonical paths in resolveWithinRoot / readFileSafe
    const cache = createPathResolutionCache();
    const aliasFile = path.join(aliasRoot, 'backend', 'src', 'index.ts');
    const canonicalFile = path.join(resolvedCanonical, 'backend', 'src', 'index.ts');

    const read1 = readFileSafe(aliasFile, resolvedCanonical, undefined, cache);
    const read2 = readFileSafe(canonicalFile, aliasRoot, undefined, cache);
    expect(read1.ok).toBe(true);
    expect(read2.ok).toBe(true);

    // Full ScanEngine run via aliasRoot produces clean relative paths and complete coverage
    const engine = new ScanEngine(createDefaultScannerRegistry());
    const report = await engine.run({ root: aliasRoot, scanners: ['secrets', 'environment'], offline: true });
    expect(report.coverage?.isComplete).toBe(true);
    expect(report.coverage?.excludedFiles).toBe(1);
    for (const f of report.findings) {
      expect(f.location.file).not.toContain('..');
    }
  });

  it('allows internal symlinks within root and rejects symlinks escaping outside root', () => {
    const base = makeTempDir('securetrail-m1232-symlink-');
    const repo = path.join(base, 'repo');
    const outside = path.join(base, 'outside');
    fs.mkdirSync(path.join(repo, 'sub'), { recursive: true });
    fs.mkdirSync(outside, { recursive: true });

    const internalTarget = path.join(repo, 'sub', 'inside.txt');
    const externalTarget = path.join(outside, 'secret.txt');
    fs.writeFileSync(internalTarget, 'inside=ok\n');
    fs.writeFileSync(externalTarget, 'outside=secret\n');

    const internalLink = path.join(repo, 'link-inside');
    const externalLink = path.join(repo, 'link-outside');

    let linksCreated = true;
    try {
      fs.symlinkSync(path.join(repo, 'sub'), internalLink, process.platform === 'win32' ? 'junction' : 'dir');
      fs.symlinkSync(outside, externalLink, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      linksCreated = false;
    }

    if (linksCreated) {
      const cache = createPathResolutionCache();
      const insideResolved = resolveWithinRoot(repo, path.join(internalLink, 'inside.txt'), cache);
      expect(insideResolved).toBe(resolveCanonicalPath(internalTarget));

      expect(() =>
        resolveWithinRoot(repo, path.join(externalLink, 'secret.txt'), cache)
      ).toThrow(PathBoundaryError);

      const escapedRead = readFileSafe(path.join(externalLink, 'secret.txt'), repo, undefined, cache);
      expect(escapedRead.ok).toBe(false);
      expect(escapedRead.diagnostic?.code).toBe('PATH_OUTSIDE_ROOT');
    }

    // Direct traversal & absolute external path always rejected
    expect(() => resolveWithinRoot(repo, '../outside/secret.txt')).toThrow(PathBoundaryError);
    expect(() => resolveWithinRoot(repo, externalTarget)).toThrow(PathBoundaryError);
  });

  it('normalizes relative paths and preserves Git status when projectRoot is a symlink/junction alias', async () => {
    const base = makeTempDir('securetrail-m1352-alias-git-');
    const realRepo = path.join(base, 'real-repo');
    const aliasRepo = path.join(base, 'nested', 'alias-repo');
    fs.mkdirSync(path.join(realRepo, 'tests'), { recursive: true });
    fs.mkdirSync(path.dirname(aliasRepo), { recursive: true });

    execFileSync('git', ['init'], { cwd: realRepo, stdio: 'ignore' });
    fs.writeFileSync(path.join(realRepo, '.gitignore'), 'tests/.env.local\n');
    const synthAws = 'AKIA' + '9KMP2XQ8VL4NR7WZ';
    fs.writeFileSync(path.join(realRepo, 'tests', '.env.local'), `AWS_ACCESS_KEY_ID=${synthAws}\n`);

    let linked = true;
    try {
      fs.symlinkSync(realRepo, aliasRepo, process.platform === 'win32' ? 'junction' : 'dir');
    } catch {
      linked = false;
    }

    if (linked) {
      const canonicalFile = path.join(resolveCanonicalPath(realRepo), 'tests', '.env.local');
      expect(normalizeRelativePath(aliasRepo, canonicalFile)).toBe('tests/.env.local');
      expect(fileIdentity(aliasRepo, canonicalFile)).toBe('tests/.env.local');

      const out = await new SecretScanner().scan({
        projectRoot: aliasRepo,
        fileDiagnostics: [],
        config: {
          scanners: ['secrets'],
          excludeDirs: ['.git'],
          followSymlinks: false,
          maxFileSizeBytes: 1024 * 1024,
          maxFiles: 1000,
          concurrency: 2,
          scannerTimeoutMs: 10000,
          allowlist: [],
        },
      });
      expect(out.findings[0]?.metadata?.gitStatus).toBe('ignored');
      expect(out.findings[0]?.metadata?.contextClassification).toBe('gitignored_test_env');
    }
  });
});
