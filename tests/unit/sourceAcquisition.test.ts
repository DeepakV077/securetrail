import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createSourceAcquisition } from '../../src/core/engine/sourceAcquisition';
import { createPathResolutionCache } from '../../src/utils/filesystem/safeFs';
import { ScanEngine, createDefaultScannerRegistry } from '../../src/core';

let fixture: string;
let root: string;
let reader: ReturnType<typeof createSourceAcquisition>;

beforeEach(() => {
  fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-shared-source-'));
  root = path.join(fixture, 'repo');
  fs.mkdirSync(root);
  reader = createSourceAcquisition(createPathResolutionCache());
});

afterEach(() => {
  reader.close();
  jest.restoreAllMocks();
  fs.rmSync(fixture, { recursive: true, force: true });
});

test('overlapping consumers receive one immutable observation and later stages acquire fresh data', async () => {
  const file = path.join(root, 'example.ts');
  fs.writeFileSync(file, 'const value = 1;');
  const [first, second] = await Promise.all([
    reader.acquire(file, root, 512), reader.acquire(file, root, 512),
  ]);
  expect(first).toBe(second);
  expect(first).toMatchObject({ ok: true, content: 'const value = 1;', identity: 'example.ts', encoding: 'utf-8' });
  expect(Object.isFrozen(first)).toBe(true);
  expect(Reflect.set(first!, 'content', 'changed by consumer')).toBe(false);
  fs.writeFileSync(file, 'const value = 22;');
  expect(await reader.acquire(file, root, 512)).toMatchObject({ ok: true, content: 'const value = 22;' });
  fs.renameSync(file, path.join(root, 'moved.ts'));
  expect(await reader.acquire(file, root, 512)).toMatchObject({ ok: false });
});

test('cancellation during a descriptor read releases the handle and drops the text', async () => {
  const file = path.join(root, 'cancel.ts');
  fs.writeFileSync(file, 'const value = 1;');
  const abort = new AbortController();
  const rawFs: typeof fs = require('fs');
  const read = rawFs.readSync;
  jest.spyOn(rawFs, 'readSync').mockImplementationOnce((...args: Parameters<typeof read>) => {
    const bytes = read(...args);
    abort.abort();
    return bytes;
  });
  expect(await reader.acquire(file, root, 512, abort.signal)).toBeUndefined();
  fs.unlinkSync(file);
  expect(await reader.acquire(file, root, 512)).toMatchObject({ ok: false });
});

test('the engine shares environment and SAST source reads and preserves findings and outcomes', async () => {
  const file = path.join(root, 'app.ts');
  fs.writeFileSync(file, 'const value = process.env.EXAMPLE;\nexport function handler(req: any) { eval(req.query.code); }');
  const safeFs: typeof import('../../src/utils/filesystem/safeFs') = require('../../src/utils/filesystem/safeFs');
  const read = jest.spyOn(safeFs, 'readFileSafe');
  const engine = new ScanEngine(createDefaultScannerRegistry());
  const run = (concurrency: number) => engine.run({
    root, scanners: ['environment', 'sast'], configOverrides: { concurrency },
  });
  const reads = (): number => read.mock.calls.filter(([name]) => path.basename(name) === 'app.ts').length;
  const separate = await run(1);
  expect(reads()).toBe(2);
  read.mockClear();
  const shared = await run(4);
  expect(reads()).toBe(1);
  expect(shared.findings.map(finding => finding.fingerprint)).toEqual(separate.findings.map(finding => finding.fingerprint));
  expect(shared.findings.some(finding => finding.scanner === 'sast')).toBe(true);
  expect(shared.coverage).toEqual(separate.coverage);
});

test.each(['root', 'parent'])('revalidates containment after a cached %s becomes a junction', async scope => {
  const parent = path.join(root, 'src');
  const external = path.join(fixture, 'external');
  fs.mkdirSync(parent);
  fs.mkdirSync(path.join(external, 'src'), { recursive: true });
  const file = path.join(parent, 'main.ts');
  fs.writeFileSync(file, 'in scope');
  const replacement = scope === 'root' ? external : path.join(external, 'src');
  fs.writeFileSync(path.join(external, 'src', 'main.ts'), 'outside');
  expect(await reader.acquire(file, root, 32)).toMatchObject({ ok: true });
  const renamed = scope === 'root' ? root : parent;
  fs.renameSync(renamed, path.join(fixture, 'moved'));
  fs.symlinkSync(replacement, renamed, 'junction');
  expect(await reader.acquire(file, root, 32)).toMatchObject({
    ok: false, diagnostic: { code: 'PATH_OUTSIDE_ROOT' },
  });
});

test('a detected truncation during the descriptor read invalidates both consumers', async () => {
  const file = path.join(root, 'changed.ts');
  fs.writeFileSync(file, 'const value = 12345;');
  const rawFs: typeof fs = require('fs');
  const read = rawFs.readSync;
  jest.spyOn(rawFs, 'readSync').mockImplementationOnce((...args: Parameters<typeof read>) => {
    const bytes = read(...args);
    fs.truncateSync(file, 2);
    return bytes;
  });
  const results = await Promise.all([reader.acquire(file, root, 512), reader.acquire(file, root, 512)]);
  expect(results[0]).toBe(results[1]);
  expect(results[0]).toMatchObject({
    ok: false, diagnostic: { code: 'READ_ERROR', message: 'Source changed during acquisition' },
  });
  expect(results[0]?.content).toBeUndefined();
  expect(await reader.acquire(file, root, 512)).toMatchObject({ ok: true, content: 'co' });
});

test('aborted consumers detach, and closing the batch settles pending and future reads', async () => {
  const file = path.join(root, 'main.ts');
  fs.writeFileSync(file, 'example');
  const stopped = new AbortController();
  const canceled = reader.acquire(file, root, 32, stopped.signal);
  const active = reader.acquire(file, root, 32);
  stopped.abort();
  expect(await canceled).toBeUndefined();
  expect(await active).toMatchObject({ ok: true, content: 'example' });
  expect(await reader.acquire(file, root, 32, stopped.signal)).toBeUndefined();
  const pending = reader.acquire(file, root, 32);
  reader.close();
  await expect(pending).resolves.toBeUndefined();
  await expect(reader.acquire(file, root, 32)).resolves.toBeUndefined();
});

test('bounded queue overflow completes independently at the same size limit', async () => {
  const files = Array.from({ length: 6 }, (_, index) => {
    const file = path.join(root, `${index}.ts`);
    fs.writeFileSync(file, 'sample');
    return file;
  });
  const result = await Promise.all(files.map(file => reader.acquire(file, root, 6)));
  expect(result.every(snapshot => snapshot?.content === 'sample')).toBe(true);
  expect(await reader.acquire(files[0], root, 5)).toMatchObject({
    ok: false, diagnostic: { code: 'FILE_TOO_LARGE' },
  });
});
