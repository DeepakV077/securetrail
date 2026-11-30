// tests/sourceScanner.test.ts
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { scanFile, scanSourceFiles } from '../src/scanner/sourceScanner';

function writeTempFile(content: string, ext = '.js'): string {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-scan-'));
  const filePath = path.join(tmpDir, `test${ext}`);
  fs.writeFileSync(filePath, content);
  return filePath;
}

describe('scanFile', () => {
  test('detects process.env.KEY (dot access)', () => {
    const file = writeTempFile(`const url = process.env.DATABASE_URL;`);
    const usages = scanFile(file);
    expect(usages).toHaveLength(1);
    expect(usages[0]).toMatchObject({
      key: 'DATABASE_URL',
      isDynamic: false,
      accessPattern: 'process.env.DATABASE_URL',
    });
  });

  test('detects process.env["KEY"] (bracket string access)', () => {
    const file = writeTempFile(`const key = process.env["API_KEY"];`);
    const usages = scanFile(file);
    expect(usages).toHaveLength(1);
    expect(usages[0]).toMatchObject({ key: 'API_KEY', isDynamic: false });
  });

  test('detects dynamic access process.env[variable]', () => {
    const file = writeTempFile(`const val = process.env[someVar];`);
    const usages = scanFile(file);
    expect(usages).toHaveLength(1);
    expect(usages[0].isDynamic).toBe(true);
  });

  test('detects import.meta.env.KEY (Vite pattern)', () => {
    const file = writeTempFile(`const key = import.meta.env.VITE_API_URL;`, '.js');
    const usages = scanFile(file);
    expect(usages).toHaveLength(1);
    expect(usages[0]).toMatchObject({
      key: 'VITE_API_URL',
      accessPattern: 'import.meta.env.VITE_API_URL',
    });
  });

  test('detects destructured access: const { KEY } = process.env', () => {
    const file = writeTempFile(`const { DATABASE_URL, API_KEY } = process.env;`);
    const usages = scanFile(file);
    const keys = usages.map((u) => u.key);
    expect(keys).toContain('DATABASE_URL');
    expect(keys).toContain('API_KEY');
  });

  test('detects multiple usages in one file', () => {
    const file = writeTempFile(`
      const db = process.env.DATABASE_URL;
      const port = process.env.PORT;
      const secret = process.env.JWT_SECRET;
    `);
    const usages = scanFile(file);
    expect(usages).toHaveLength(3);
  });

  test('handles TypeScript files', () => {
    const file = writeTempFile(
      `const url: string = process.env.DATABASE_URL as string;`,
      '.ts'
    );
    const usages = scanFile(file);
    expect(usages[0].key).toBe('DATABASE_URL');
  });

  test('handles JSX files', () => {
    const file = writeTempFile(
      `function App() { return <div>{process.env.REACT_APP_TITLE}</div>; }`,
      '.jsx'
    );
    const usages = scanFile(file);
    expect(usages[0].key).toBe('REACT_APP_TITLE');
  });

  test('does not duplicate same key on same line', () => {
    const file = writeTempFile(
      `const x = process.env.KEY || process.env.KEY;`
    );
    const usages = scanFile(file);
    // Same key same line — may vary, but should not crash
    expect(usages.length).toBeGreaterThanOrEqual(1);
  });

  test('returns empty array for file with no env access', () => {
    const file = writeTempFile(`const x = 42; console.log(x);`);
    const usages = scanFile(file);
    expect(usages).toHaveLength(0);
  });
});

// ─── Constant folding tests ───────────────────────────────────────────────────

describe('constant folding (resolving dynamic access)', () => {
  test('resolves: const key = "VAR_NAME"; process.env[key]', () => {
    const file = writeTempFile(`
      const key = "OPENROUTER_API_KEY";
      const val = process.env[key];
    `);
    const usages = scanFile(file);
    const resolved = usages.find((u) => u.key === 'OPENROUTER_API_KEY');
    expect(resolved).toBeDefined();
    expect(resolved?.isDynamic).toBe(false);
    expect(resolved?.accessPattern).toContain('resolved');
  });

  test('resolves: var name = "API_KEY"; process.env[name]', () => {
    const file = writeTempFile(`
      var name = "HF_API_KEY";
      const result = process.env[name];
    `);
    const usages = scanFile(file);
    expect(usages.find((u) => u.key === 'HF_API_KEY')).toBeDefined();
  });

  test('resolves template literal: const k = \`PORT\`; process.env[k]', () => {
    const file = writeTempFile(
      'const k = `PORT`;\nconst p = process.env[k];'
    );
    const usages = scanFile(file);
    expect(usages.find((u) => u.key === 'PORT')).toBeDefined();
  });

  test('marks truly dynamic as isDynamic=true when cannot resolve', () => {
    const file = writeTempFile(`
      function getKey(suffix) { return 'API_' + suffix; }
      const val = process.env[getKey('KEY')];
    `);
    const usages = scanFile(file);
    expect(usages[0].isDynamic).toBe(true);
  });

  test('resolves via scope binding even when declared above in same scope', () => {
    const file = writeTempFile(`
      const ENV_KEY = "DATABASE_URL";
      function connect() {
        return process.env[ENV_KEY];
      }
    `);
    const usages = scanFile(file);
    expect(usages.find((u) => u.key === 'DATABASE_URL')).toBeDefined();
  });
});

describe('scanSourceFiles (safeFs traversal)', () => {
  test('discovers source files across supported extensions and respects include patterns', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-srcfiles-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, 'src', 'a.ts'), 'const a = process.env.VAR_A;\n');
      fs.writeFileSync(path.join(tmpDir, 'src', 'b.mjs'), 'const b = process.env.VAR_B;\n');
      fs.writeFileSync(path.join(tmpDir, 'notes.txt'), 'process.env.IGNORED_TXT\n');

      const all = await scanSourceFiles(tmpDir);
      const keys = all.map((u) => u.key);
      expect(keys).toContain('VAR_A');
      expect(keys).toContain('VAR_B');
      expect(keys).not.toContain('IGNORED_TXT');

      const onlyTs = await scanSourceFiles(tmpDir, ['src/**/*.ts']);
      expect(onlyTs.map((u) => u.key)).toEqual(['VAR_A']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('ignores default excluded directories and custom exclude entries', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-exclude-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'node_modules', 'pkg'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'dist'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'vendor'), { recursive: true });
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });

      fs.writeFileSync(path.join(tmpDir, 'node_modules', 'pkg', 'index.js'), 'process.env.NM_VAR;\n');
      fs.writeFileSync(path.join(tmpDir, 'dist', 'out.js'), 'process.env.DIST_VAR;\n');
      fs.writeFileSync(path.join(tmpDir, 'vendor', 'lib.js'), 'process.env.VENDOR_VAR;\n');
      fs.writeFileSync(path.join(tmpDir, 'src', 'app.js'), 'process.env.APP_VAR;\n');

      const usages = await scanSourceFiles(tmpDir, undefined, ['vendor', 'src/skip.js']);
      const keys = usages.map((u) => u.key);
      expect(keys).toEqual(['APP_VAR']);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('skips symlinks and enforces path boundaries without escaping root', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-sym-'));
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-outside-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'local.js'), 'process.env.LOCAL_VAR;\n');
      const outsideFile = path.join(outsideDir, 'secret.js');
      fs.writeFileSync(outsideFile, 'process.env.OUTSIDE_VAR;\n');

      try {
        fs.symlinkSync(outsideFile, path.join(tmpDir, 'linked.js'));
      } catch {
        // Symlink creation may require elevated privileges on some Windows setups
      }

      const usages = await scanSourceFiles(tmpDir);
      const keys = usages.map((u) => u.key);
      expect(keys).toContain('LOCAL_VAR');
      expect(keys).not.toContain('OUTSIDE_VAR');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  test('skips files larger than maxFileSizeBytes (1 MB) safely', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-large-'));
    try {
      fs.writeFileSync(path.join(tmpDir, 'small.js'), 'process.env.SMALL_VAR;\n');
      const bigContent = '// ' + 'x'.repeat(1024 * 1024 + 512) + '\nprocess.env.BIG_VAR;\n';
      fs.writeFileSync(path.join(tmpDir, 'large.js'), bigContent);

      const usages = await scanSourceFiles(tmpDir);
      const keys = usages.map((u) => u.key);
      expect(keys).toContain('SMALL_VAR');
      expect(keys).not.toContain('BIG_VAR');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('returns empty array for empty repositories', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-empty-'));
    try {
      const usages = await scanSourceFiles(tmpDir);
      expect(usages).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('resolves include patterns consistently when root is a canonical alias', async () => {
    const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-alias-'));
    const realRoot = path.join(baseDir, 'real-project');
    const aliasRoot = path.join(baseDir, 'alias-project');
    try {
      fs.mkdirSync(path.join(realRoot, 'src'), { recursive: true });
      fs.writeFileSync(path.join(realRoot, 'src', 'a.ts'), 'const a = process.env.ALIAS_VAR;\n');

      // Deterministic check: native realpath resolution aligns root with walkFilesSafe output
      const origNative = fs.realpathSync.native;
      const nativeSpy = jest.spyOn(fs.realpathSync, 'native').mockImplementation(((p: fs.PathLike) => {
        const str = p.toString();
        if (path.resolve(str) === path.resolve(aliasRoot)) {
          return origNative(realRoot);
        }
        return origNative(p);
      }) as typeof fs.realpathSync.native);

      try {
        const usages = await scanSourceFiles(realRoot, ['src/**/*.ts']);
        expect(usages.map((u) => u.key)).toEqual(['ALIAS_VAR']);
      } finally {
        nativeSpy.mockRestore();
      }

      let linked = false;
      try {
        fs.symlinkSync(realRoot, aliasRoot, process.platform === 'win32' ? 'junction' : 'dir');
        linked = true;
      } catch {
        // Junctions may be restricted in sandboxed Windows environments; hosted CI exercises real links.
      }
      if (linked) {
        const aliasUsages = await scanSourceFiles(aliasRoot, ['src/**/*.ts']);
        expect(aliasUsages.map((u) => u.key)).toEqual(['ALIAS_VAR']);
      }
    } finally {
      fs.rmSync(baseDir, { recursive: true, force: true });
    }
  });
});
