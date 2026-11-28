// tests/unit/dependencyGraph.test.ts
import { buildDependencyGraph } from '../../src/scanners/dependencies/analyzers/dependencyGraphAnalyzer';
import { parsePackageJson } from '../../src/scanners/dependencies/parsers/packageJsonParser';
import { parsePackageLock } from '../../src/scanners/dependencies/parsers/packageLockParser';

describe('DependencyGraphAnalyzer (Stage 2)', () => {
  test('classifies direct vs transitive deps, traces introducedBy, and detects version conflicts', () => {
    const manifest = parsePackageJson(
      JSON.stringify({
        name: 'demo',
        dependencies: { express: '^4.18.0' },
        devDependencies: { jest: '^29.0.0' },
      }),
      '/repo/package.json',
      'package.json'
    );

    const lockfile = parsePackageLock(
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo' },
          'node_modules/express': {
            version: '4.19.2',
            integrity: 'sha512-exp',
            dependencies: { ms: '2.1.2' },
          },
          'node_modules/ms': {
            version: '2.1.2',
            integrity: 'sha512-ms1',
          },
          'node_modules/jest': {
            version: '29.7.0',
            dev: true,
            dependencies: { ms: '2.1.3' },
          },
          'node_modules/jest/node_modules/ms': {
            version: '2.1.3',
            dev: true,
          },
        },
      }),
      '/repo/package-lock.json',
      'package-lock.json'
    );

    const graph = buildDependencyGraph(manifest, lockfile);

    expect(graph.hasLockfile).toBe(true);
    expect(graph.records).toHaveLength(4);

    const expressRec = graph.records.find((r) => r.name === 'express')!;
    expect(expressRec.isDirect).toBe(true);
    expect(expressRec.hasIntegrity).toBe(true);

    const msOld = graph.records.find((r) => r.name === 'ms' && r.installedVersion === '2.1.2')!;
    expect(msOld.isDirect).toBe(false);
    expect(msOld.scopes).toEqual(['transitive']);
    expect(msOld.introducedBy).toContain('express');

    const msNew = graph.records.find((r) => r.name === 'ms' && r.installedVersion === '2.1.3')!;
    expect(msNew.hasIntegrity).toBe(false);

    expect(graph.conflicts).toEqual([{ name: 'ms', versions: ['2.1.2', '2.1.3'] }]);
  });

  test('does not invent installed versions when lockfile is missing', () => {
    const manifest = parsePackageJson(
      JSON.stringify({
        name: 'no-lock',
        dependencies: { lodash: '^4.17.21' },
      }),
      '/repo/package.json',
      'package.json'
    );

    const graph = buildDependencyGraph(manifest, undefined);
    expect(graph.hasLockfile).toBe(false);
    expect(graph.records).toHaveLength(1);
    expect(graph.records[0].installedVersion).toBeNull();
    expect(graph.records[0].declaredRange).toBe('^4.17.21');
    expect(graph.unresolvedDependencies).toHaveLength(1);
  });

  test('respects includeDevDependencies=false', () => {
    const manifest = parsePackageJson(
      JSON.stringify({
        name: 'prod-only',
        dependencies: { express: '^4.18.0' },
        devDependencies: { jest: '^29.0.0' },
      }),
      '/repo/package.json',
      'package.json'
    );

    const lockfile = parsePackageLock(
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': { name: 'prod-only' },
          'node_modules/express': { version: '4.19.2', integrity: 'sha512-e' },
          'node_modules/jest': { version: '29.7.0', dev: true, integrity: 'sha512-j' },
        },
      }),
      '/repo/package-lock.json',
      'package-lock.json'
    );

    const graph = buildDependencyGraph(manifest, lockfile, { includeDevDependencies: false });
    expect(graph.records.map((r) => r.name)).toEqual(['express']);
  });
});
