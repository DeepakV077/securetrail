// tests/unit/safeFs.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PathBoundaryError } from '../../src/core/errors/scanErrors';
import { readFileSafe, resolveWithinRoot, walkFilesSafe } from '../../src/utils/filesystem/safeFs';

function makeTempProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-safefs-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

describe('Safe Filesystem Traversal', () => {
  test('resolveWithinRoot blocks path traversal outside root', () => {
    const root = makeTempProject({ 'src/app.ts': 'export const a = 1;' });
    expect(() => resolveWithinRoot(root, '../outside.txt')).toThrow(PathBoundaryError);
    expect(() => resolveWithinRoot(root, path.resolve(root, '../../etc/passwd'))).toThrow(
      PathBoundaryError
    );
  });

  test('walkFilesSafe excludes default dirs and records oversized files', async () => {
    const root = makeTempProject({
      'src/ok.ts': 'const x = 1;',
      'node_modules/pkg/index.js': 'module.exports = {};',
      'dist/bundle.js': 'console.log(1);',
      'src/huge.ts': 'a'.repeat(500),
    });

    const result = await walkFilesSafe(root, {
      excludeDirs: ['node_modules', 'dist'],
      extensions: ['.ts', '.js'],
      maxFileSizeBytes: 100,
    });

    expect(result.files.map((f) => path.basename(f))).toEqual(['ok.ts']);
    expect(result.diagnostics.some((d) => d.code === 'FILE_TOO_LARGE' && d.file === 'src/huge.ts')).toBe(
      true
    );
  });

  test('walkFilesSafe enforces maxFiles limit', async () => {
    const root = makeTempProject({
      'a.ts': '1',
      'b.ts': '2',
      'c.ts': '3',
    });

    const result = await walkFilesSafe(root, { maxFiles: 2 });
    expect(result.files).toHaveLength(2);
    expect(result.diagnostics.some((d) => d.code === 'MAX_FILES_REACHED')).toBe(true);
  });

  test('readFileSafe rejects paths outside root and oversized files', () => {
    const root = makeTempProject({
      'small.txt': 'hello',
      'large.txt': 'x'.repeat(200),
    });

    const ok = readFileSafe('small.txt', root, 100);
    expect(ok.ok).toBe(true);
    expect(ok.content).toBe('hello');

    const tooLarge = readFileSafe('large.txt', root, 100);
    expect(tooLarge.ok).toBe(false);
    expect(tooLarge.diagnostic?.code).toBe('FILE_TOO_LARGE');

    const outside = readFileSafe('../secret.txt', root, 100);
    expect(outside.ok).toBe(false);
    expect(outside.diagnostic?.code).toBe('PATH_OUTSIDE_ROOT');
  });
});
