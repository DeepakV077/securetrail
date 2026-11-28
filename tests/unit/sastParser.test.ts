// tests/unit/sastParser.test.ts
import { detectSastLanguage, parseSastFile } from '../../src/scanners/sast/parser/astParser';

describe('SAST AST Parser & Complexity Budgets (Stage 2)', () => {
  test('detects JS/JSX/TS/TSX and skips .d.ts declarations', () => {
    expect(detectSastLanguage('a.js')).toBe('js');
    expect(detectSastLanguage('a.jsx')).toBe('jsx');
    expect(detectSastLanguage('a.ts')).toBe('ts');
    expect(detectSastLanguage('a.tsx')).toBe('tsx');
    expect(detectSastLanguage('types.d.ts')).toBeNull();
    expect(detectSastLanguage('style.css')).toBeNull();
  });

  test('parses valid TypeScript and records nodeCount and maxDepth', () => {
    const res = parseSastFile(
      '/repo/src/app.ts',
      'src/app.ts',
      'export function greet(name: string): string { return `Hello ${name}`; }'
    );
    expect(res).not.toBeNull();
    expect(res!.ast).not.toBeNull();
    expect(res!.hasMaterialParseErrors).toBe(false);
    expect(res!.nodeCount).toBeGreaterThan(5);
    expect(res!.maxDepth).toBeGreaterThan(2);
  });

  test('records parseErrors on malformed syntax without silently claiming clean AST', () => {
    const res = parseSastFile(
      '/repo/src/broken.ts',
      'src/broken.ts',
      'const x = ; function ( { return 1; }'
    );
    expect(res).not.toBeNull();
    expect(res!.hasMaterialParseErrors).toBe(true);
    expect(res!.parseErrors.length).toBeGreaterThan(0);
  });

  test('enforces maxAstNodes budget and skips minified bundles', () => {
    const minified = 'var a=1;' + 'b=2;'.repeat(1200);
    const minRes = parseSastFile('/repo/dist/app.min.js', 'dist/app.min.js', minified);
    expect(minRes!.ast).toBeNull();
    expect(minRes!.abortedByBudget).toContain('minified');

    const normal = 'const a = 1; const b = 2; const c = a + b;';
    const budgetRes = parseSastFile('/repo/src/a.js', 'src/a.js', normal, { maxAstNodes: 3 });
    expect(budgetRes!.ast).toBeNull();
    expect(budgetRes!.abortedByBudget).toContain('node count');
  });
});
