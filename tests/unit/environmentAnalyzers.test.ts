// tests/unit/environmentAnalyzers.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { detectFramework } from '../../src/frameworks/detector';
import {
  detectFallbackUsages,
  isSensitiveVarName,
  parseEnvContent,
} from '../../src/scanners/environment';

describe('Environment Parsers, Classifiers & AST Fallbacks', () => {
  test('parseEnvContent supports export, quotes, multiline, escapes, comments, and var refs', () => {
    const content = [
      '# header comment',
      'export PORT=8080 # inline comment',
      'QUOTED="hello\\nworld"',
      "SINGLE='raw $VALUE'",
      'MULTILINE="line1',
      'line2"',
      'REF_URL=https://${HOST}/api',
      'EMPTY=',
      'PORT=9090',
    ].join('\n');

    const { entries, duplicates } = parseEnvContent(content, '.env');
    expect(entries.find((e) => e.key === 'PORT' && e.hasExportPrefix)?.value).toBe('8080');
    expect(entries.find((e) => e.key === 'QUOTED')?.value).toBe('hello\nworld');
    expect(entries.find((e) => e.key === 'SINGLE')?.value).toBe('raw $VALUE');
    expect(entries.find((e) => e.key === 'MULTILINE')?.value).toBe('line1\nline2');
    expect(entries.find((e) => e.key === 'REF_URL')?.hasVariableReference).toBe(true);
    expect(entries.find((e) => e.key === 'EMPTY')?.value).toBe('');
    expect(duplicates).toEqual([{ key: 'PORT', lines: [2, 9] }]);
  });

  test('isSensitiveVarName distinguishes public URLs from credentials', () => {
    expect(isSensitiveVarName('NEXT_PUBLIC_API_URL')).toBe(false);
    expect(isSensitiveVarName('VITE_APP_TITLE')).toBe(false);
    expect(isSensitiveVarName('NEXT_PUBLIC_STRIPE_SECRET')).toBe(true);
    expect(isSensitiveVarName('VITE_API_KEY')).toBe(true);
    expect(isSensitiveVarName('VITE_CUSTOM_PUBLIC_KEY', [], ['VITE_CUSTOM_PUBLIC_KEY'])).toBe(false);
    expect(isSensitiveVarName('CUSTOM_INTERNAL_SEED', ['INTERNAL_SEED'])).toBe(true);
  });

  test('detectFallbackUsages finds hardcoded fallbacks via Babel AST', () => {
    const code = `
      const s = process.env.JWT_SECRET || 'dev-secret';
      const k = process.env.API_KEY ?? 'changeme';
      const { SESSION_SECRET = 'fallback-secret' } = process.env;
    `;
    const fallbacks = detectFallbackUsages(code, 'src/config.ts');
    expect(fallbacks).toHaveLength(3);
    expect(fallbacks.map((f) => f.key)).toEqual(['JWT_SECRET', 'API_KEY', 'SESSION_SECRET']);
  });

  test('detectFramework identifies Angular and SvelteKit projects', () => {
    const ngDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-ng-'));
    fs.writeFileSync(
      path.join(ngDir, 'package.json'),
      JSON.stringify({ dependencies: { '@angular/core': '^17.0.0' } })
    );
    expect(detectFramework(ngDir)).toBe('angular');

    const skDir = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-sk-'));
    fs.writeFileSync(
      path.join(skDir, 'package.json'),
      JSON.stringify({ devDependencies: { '@sveltejs/kit': '^2.0.0', vite: '^5.0.0' } })
    );
    expect(detectFramework(skDir)).toBe('sveltekit');
  });
});
