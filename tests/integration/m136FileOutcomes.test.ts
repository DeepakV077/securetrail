import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine, ScannerRegistry } from '../../src/core';
import { FileOutcome, FileOutcomeRecord, recordFileOutcome } from '../../src/core/engine/fileCoverage';
import { ScannerCategory } from '../../src/core/findings/finding';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';

test('scanner outcomes aggregate distinct paths and retain incomplete outcomes across overlap', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-outcomes-'));
  try {
    const registry = new ScannerRegistry();
    const register = (id: ScannerCategory, outcomes: Array<[string, FileOutcome]>): void => {
      registry.register({
        id,
        name: id,
        version: '1',
        supportedExtensions: [],
        async scan(context) {
          const fileOutcomes = new Map<string, FileOutcomeRecord>();
          for (const [file, outcome] of outcomes) {
            recordFileOutcome(fileOutcomes, context.projectRoot, file, outcome);
          }
          return { findings: [], fileOutcomes };
        },
      });
    };
    register('secrets', [['shared.ts', 'analyzed'], ['a.ts', 'analyzed'], ['limited.ts', 'timedOut']]);
    register('sast', [['shared.ts', 'partial'], ['b.ts', 'analyzed'], ['limited.ts', 'timedOut']]);
    const report = await new ScanEngine(registry).run({ root, scanners: ['secrets', 'sast'] });
    expect(report.coverage).toMatchObject({
      analyzedFiles: 3,
      timedOutFiles: 1,
      isComplete: false,
      fileOutcomes: { observedFiles: 4, partiallyAnalyzedFiles: 1, analyzedFiles: 3, timedOutFiles: 1 },
    });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('keeps completed file outcomes when an active scanner is cancelled', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-outcomes-cancel-'));
  const cancel = new AbortController();
  try {
    const registry = new ScannerRegistry();
    registry.register({
      id: 'secrets', name: 'Fixture', version: '1', supportedExtensions: [],
      async scan(context) {
        context.registerFileOutcomes?.(interruption => new Map<string, FileOutcomeRecord>([
          ['done.ts', { outcome: 'analyzed' }],
          ['pending.ts', { outcome: interruption, reason: 'SCANNER_INTERRUPTED' }],
        ]));
        setImmediate(() => cancel.abort());
        return new Promise(() => undefined);
      },
    });
    const report = await new ScanEngine(registry).run({ root, scanners: ['secrets'], abortSignal: cancel.signal });
    expect(report.coverage).toMatchObject({
      isComplete: false, analyzedFiles: 1, cancelledFiles: 1,
      fileOutcomes: { observedFiles: 2, analyzedFiles: 1, cancelledFiles: 1 },
    });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('reports unique known exclusions without counting pruned directory members', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-excluded-outcomes-'));
  try {
    fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored.txt\n');
    fs.writeFileSync(path.join(root, 'ignored.txt'), 'ignored');
    fs.writeFileSync(path.join(root, 'main.ts'), 'export const value = 1;');
    fs.mkdirSync(path.join(root, 'node_modules'));
    fs.writeFileSync(path.join(root, 'node_modules', 'pruned.js'), 'fixture');
    const report = await new ScanEngine(createDefaultScannerRegistry()).run({ root, scanners: ['secrets'] });
    expect(report.coverage).toMatchObject({
      isComplete: true, excludedFiles: 1, excludedDirsMatched: ['node_modules'],
      fileOutcomes: { excludedFiles: 1 },
    });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
