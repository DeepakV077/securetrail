// tests/unit/dependencyParsers.test.ts
import { parsePackageJson } from '../../src/scanners/dependencies/parsers/packageJsonParser';
import { parsePackageLock } from '../../src/scanners/dependencies/parsers/packageLockParser';
import { parsePnpmLock } from '../../src/scanners/dependencies/parsers/pnpmLockParser';
import { parseYarnLock } from '../../src/scanners/dependencies/parsers/yarnLockParser';

describe('Dependency Manifest & Lockfile Parsers (Stage 2)', () => {
  test('parsePackageJson extracts prod, dev, optional, peer deps and license', () => {
    const manifest = parsePackageJson(
      JSON.stringify({
        name: 'my-app',
        version: '1.0.0',
        license: 'MIT',
        dependencies: { express: '^4.18.0', '@scope/core': '~1.2.0' },
        devDependencies: { jest: '^29.0.0' },
        optionalDependencies: { fsevents: '^2.3.0' },
        peerDependencies: { react: '^18.0.0' },
      }),
      '/repo/package.json',
      'package.json'
    );

    expect(manifest.malformed).toBeUndefined();
    expect(manifest.name).toBe('my-app');
    expect(manifest.license).toBe('MIT');
    expect(manifest.dependencies).toHaveLength(5);
    expect(manifest.dependencies.find((d) => d.name === 'jest')?.scope).toBe('dev');
    expect(manifest.dependencies.find((d) => d.name === 'fsevents')?.scope).toBe('optional');
    expect(manifest.dependencies.find((d) => d.name === 'react')?.scope).toBe('peer');
  });

  test('parsePackageJson flags malformed JSON safely', () => {
    const res = parsePackageJson('{bad json', '/repo/package.json', 'package.json');
    expect(res.malformed).toBe(true);
    expect(res.error).toContain('Malformed JSON');
  });

  test('parsePackageLock supports npm v2/v3 with nested and scoped packages', () => {
    const lock = parsePackageLock(
      JSON.stringify({
        name: 'app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'app', version: '1.0.0' },
          'node_modules/express': {
            version: '4.19.2',
            integrity: 'sha512-abc',
            dependencies: { 'body-parser': '1.20.2' },
          },
          'node_modules/express/node_modules/ms': {
            version: '2.1.3',
          },
          'node_modules/@scope/pkg': {
            version: '1.0.0',
            deprecated: 'Use @scope/pkg2 instead',
            dev: true,
          },
        },
      }),
      '/repo/package-lock.json',
      'package-lock.json'
    );

    expect(lock.malformed).toBeUndefined();
    expect(lock.lockfileVersion).toBe('3');
    expect(lock.packages).toHaveLength(3);
    expect(lock.packages.find((p) => p.name === 'ms')?.version).toBe('2.1.3');
    expect(lock.packages.find((p) => p.name === '@scope/pkg')?.deprecated).toBe(
      'Use @scope/pkg2 instead'
    );
  });

  test('parsePackageLock supports v1 and flags unsupported versions', () => {
    const v1 = parsePackageLock(
      JSON.stringify({
        lockfileVersion: 1,
        dependencies: {
          lodash: {
            version: '4.17.21',
            integrity: 'sha512-xyz',
            requires: { sub: '1.0.0' },
            dependencies: { sub: { version: '1.0.0' } },
          },
        },
      }),
      '/repo/package-lock.json',
      'package-lock.json'
    );
    expect(v1.packages).toHaveLength(2);

    const unsupported = parsePackageLock(
      JSON.stringify({ lockfileVersion: 99, packages: {} }),
      '/repo/package-lock.json',
      'package-lock.json'
    );
    expect(unsupported.unsupported).toBe(true);
  });

  test('parsePnpmLock supports v6 and v9 formats and flags unsupported versions', () => {
    const v6 = parsePnpmLock(
      [
        "lockfileVersion: '6.0'",
        'packages:',
        '  /@babel/core@7.24.0(typescript@5.0.0):',
        "    resolution: {integrity: 'sha512-babel'}",
        '    dependencies:',
        '      ms: 2.1.2',
        '  /ms@2.1.2:',
        "    resolution: {integrity: 'sha512-ms'}",
      ].join('\n'),
      '/repo/pnpm-lock.yaml',
      'pnpm-lock.yaml'
    );
    expect(v6.malformed).toBeUndefined();
    expect(v6.packages).toHaveLength(2);
    expect(v6.packages.find((p) => p.name === '@babel/core')?.integrity).toBe('sha512-babel');

    const v9 = parsePnpmLock(
      [
        "lockfileVersion: '9.0'",
        'packages:',
        '  lodash@4.17.21:',
        "    resolution: {integrity: 'sha512-lod'}",
        'snapshots:',
        '  lodash@4.17.21:',
        '    dependencies:',
        '      helper: 1.0.0',
      ].join('\n'),
      '/repo/pnpm-lock.yaml',
      'pnpm-lock.yaml'
    );
    expect(v9.packages).toHaveLength(1);
    expect(v9.packages[0].dependencies).toEqual({ helper: '1.0.0' });

    const bad = parsePnpmLock(
      "lockfileVersion: '99.0'\npackages:\n",
      '/repo/pnpm-lock.yaml',
      'pnpm-lock.yaml'
    );
    expect(bad.unsupported).toBe(true);
  });

  test('parseYarnLock supports Classic v1 and Berry formats', () => {
    const classic = parseYarnLock(
      [
        '# yarn lockfile v1',
        '',
        '"@scope/pkg@^1.0.0":',
        '  version "1.2.3"',
        '  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-1.2.3.tgz"',
        '  integrity sha512-classic',
        '  dependencies:',
        '    ms "^2.1.0"',
        '',
        'ms@^2.1.0:',
        '  version "2.1.3"',
      ].join('\n'),
      '/repo/yarn.lock',
      'yarn.lock'
    );
    expect(classic.lockfileVersion).toBe('1');
    expect(classic.packages).toHaveLength(2);
    expect(classic.packages[0].dependencies).toEqual({ ms: '^2.1.0' });

    const berry = parseYarnLock(
      [
        '__metadata:',
        '  version: 6',
        '',
        '"lodash@npm:^4.17.21":',
        '  version: 4.17.21',
        '  resolution: "lodash@npm:4.17.21"',
        '  checksum: 10/abcdef',
      ].join('\n'),
      '/repo/yarn.lock',
      'yarn.lock'
    );
    expect(berry.lockfileVersion).toBe('berry');
    expect(berry.packages).toHaveLength(1);
    expect(berry.packages[0].integrity).toBe('10/abcdef');
  });
});
