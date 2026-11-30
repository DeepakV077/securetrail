// tests/integration/m133AccuracyBenchmark.test.ts
// Labelled positive/negative accuracy benchmark measuring precision, recall,
// false positives, false negatives, and determinism across M13.3 capabilities.

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { EnvironmentScanner } from '../../src/scanners/environment/scanner';
import { normalizeScanReport, ReportingEngine } from '../../src/reporting';
import { SastScanner } from '../../src/scanners/sast/scanner';
import { SecretScanner } from '../../src/scanners/secrets/scanner';

interface FindingLocation {
  scanner: string;
  ruleId: string;
  location: { file: string; startLine: number; startColumn?: number };
}

interface LabelledFinding extends FindingLocation {
  caseId: string;
}

function findingIdentity(finding: FindingLocation): string {
  const { file, startLine, startColumn } = finding.location;
  return JSON.stringify([
    finding.scanner, finding.ruleId, path.posix.normalize(file.replace(/\\/g, '/')),
    startLine, startColumn ?? null,
  ]);
}

function measureAccuracy(expected: readonly LabelledFinding[], actual: readonly FindingLocation[]) {
  const unmatched = new Map(expected.map(label => [findingIdentity(label), label.caseId]));
  if (unmatched.size !== expected.length || new Set(unmatched.values()).size !== expected.length) {
    throw new Error('Benchmark labels must have unique case IDs and finding identities.');
  }

  const matched: string[] = [];
  const unexpected: string[] = [];
  for (const finding of actual) {
    const identity = findingIdentity(finding);
    const caseId = unmatched.get(identity);
    if (caseId === undefined) {
      unexpected.push(identity);
    } else {
      matched.push(caseId);
      unmatched.delete(identity);
    }
  }

  const missing = [...unmatched.values()];
  const tp = matched.length;
  const fp = unexpected.length;
  const fn = missing.length;
  return {
    matched, unexpected, missing, tp, fp, fn,
    precision: tp + fp ? tp / (tp + fp) : 0,
    recall: tp + fn ? tp / (tp + fn) : 0,
    f1: 2 * tp + fp + fn ? 2 * tp / (2 * tp + fp + fn) : 0,
  };
}

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('M13.3 — Labelled Accuracy & Determinism Benchmark', () => {
  it('counts a replacement and a duplicate independently of the missed label', () => {
    const first = { caseId: 'first', scanner: 'sast', ruleId: 'SAST-001',
      location: { file: 'src/example.ts', startLine: 1, startColumn: 2 } };
    const second = { ...first, caseId: 'second', location: { ...first.location, startLine: 3 } };
    const matched = { ...first, location: { ...first.location, file: 'src\\example.ts' } };
    const wrong = { ...second, location: { ...second.location, startColumn: 4 } };

    expect(measureAccuracy([first, second], [matched, wrong])).toMatchObject({
      matched: ['first'], missing: ['second'], unexpected: [findingIdentity(wrong)],
      tp: 1, fp: 1, fn: 1, precision: 0.5, recall: 0.5, f1: 0.5,
    });
    expect(measureAccuracy([first, second], [matched, matched])).toMatchObject({
      tp: 1, fp: 1, fn: 1,
    });
  });

  it('achieves high precision and recall across labelled M13.3 positive and negative cases and is deterministic', async () => {
    const root = makeTempDir('st-m133-bench-');

    const rawStripe = ['sk_live', '_51H8xYzAbCdEfGhIjKlMnOpQr'].join('');
    const b64Stripe = Buffer.from(`STRIPE=${rawStripe}`, 'utf8').toString('base64');
    const hexConn = Buffer.from('mongodb://root:HardPass123@mongo.local:27017/db', 'utf8').toString('hex');

    fs.writeFileSync(
      path.join(root, 'secretsBench.ts'),
      [
        `const pos1 = Buffer.from("${b64Stripe}", "base64").toString();`,
        `const pos2 = "${hexConn}";`,
        'const pos3 = `\n  postgres://user:\n  WrapPass99@pg.internal:5432/db\n`;',
        `const neg1 = "${Buffer.from('hello world normal config string', 'utf8').toString('base64')}";`,
        'const neg2_tokenHash = "a3f5c8d9e1b2a4c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6f8a0b2c4";',
        'const neg3 = "not a secret";',
      ].join('\n')
    );

    fs.writeFileSync(
      path.join(root, 'sastSource.ts'),
      `export const getBody = (req: any) => req.body.input;`
    );
    fs.writeFileSync(
      path.join(root, 'sastSink.ts'),
      `
        import { getBody } from './sastSource';
        declare const db: any;
        declare const DOMPurify: any;
        export function testHandler(req: any, el: any) {
          // Pos 1: cross-module + multi-hop
          const a = getBody(req);
          const b = a;
          const c = b;
          db.query("SELECT * FROM t WHERE x = " + c);

          // Pos 2: direct sink
          eval(req.query.expr);

          // Neg 1: shadowed clean variable
          const q = req.query.z;
          {
            const q = "SELECT 1";
            db.query(q);
          }

          // Neg 2: sanitized XSS
          const clean = DOMPurify.sanitize(req.query.html);
          el.innerHTML = clean;
        }
      `
    );

    const runOnce = async () => {
      const registry = new ScannerRegistry();
      registry.register(new SecretScanner());
      registry.register(new SastScanner());
      registry.register(new EnvironmentScanner());
      const engine = new ScanEngine(registry);
      return engine.run({
        root,
        scanners: ['secrets', 'sast'],
        secretConfig: { allowedExtensions: ['.ts'] },
        sastConfig: { enabled: true },
      });
    };

    const report1 = await runOnce();
    const report2 = await runOnce();

    // Determinism check: identical fingerprints in same order
    expect(report1.findings.map((f) => f.fingerprint)).toEqual(
      report2.findings.map((f) => f.fingerprint)
    );

    const labels: LabelledFinding[] = [
      { caseId: 'encoded-stripe', scanner: 'secrets', ruleId: 'SEC-SECRET-022',
        location: { file: 'secretsBench.ts', startLine: 1, startColumn: 14 } },
      { caseId: 'encoded-mongodb', scanner: 'secrets', ruleId: 'SEC-SECRET-023',
        location: { file: 'secretsBench.ts', startLine: 2, startColumn: 15 } },
      { caseId: 'multiline-postgres', scanner: 'secrets', ruleId: 'SEC-SECRET-024',
        location: { file: 'secretsBench.ts', startLine: 3 } },
      { caseId: 'imported-sql-taint', scanner: 'sast', ruleId: 'SAST-001',
        location: { file: 'sastSink.ts', startLine: 10, startColumn: 10 } },
      { caseId: 'tainted-eval', scanner: 'sast', ruleId: 'SAST-004',
        location: { file: 'sastSink.ts', startLine: 13, startColumn: 10 } },
    ];
    expect(measureAccuracy(labels, report1.findings)).toMatchObject({
      unexpected: [], missing: [], tp: 5, fp: 0, fn: 0, precision: 1, recall: 1, f1: 1,
    });

    const normalized = normalizeScanReport(report1);
    const reporting = new ReportingEngine();
    for (const format of ['terminal', 'json', 'sarif'] as const) {
      const rendered = reporting.generate(normalized, { format, noColor: true, verbose: true });
      const credentials = [rawStripe, b64Stripe, hexConn, 'HardPass123', 'WrapPass99'];
      expect({ format, leaked: credentials.some(value => rendered.includes(value)) })
        .toEqual({ format, leaked: false });
    }
  });
});
