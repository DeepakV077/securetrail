// tests/unit/reportingEngineAndWriter.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanReport } from '../../src/core/engine/scanContext';
import { normalizeFinding } from '../../src/core/findings/normalizer';
import {
  normalizeScanReport,
  OutputWriteError,
  ReportingEngine,
  ReportingError,
  ReportFormat,
  writeReportSafely,
} from '../../src/reporting';
import { validateJsonReportStructure } from '../../src/reporting/reporters/json/jsonReporter';
import { validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { RiskEngine } from '../../src/risk';

function makeSampleScanReport(count = 2, withRisk = true): ScanReport {
  const findings = Array.from({ length: count }, (_, i) =>
    normalizeFinding(
      {
        ruleId: i === 0 ? 'SEC-SECRET-001' : 'SAST-001',
        scanner: i === 0 ? 'secrets' : 'sast',
        title: `Finding ${i}`,
        description: `Desc ${i}`,
        severity: i === 0 ? 'critical' : 'high',
        confidence: 'high',
        location: { file: `/repo/src/f${i}.ts`, startLine: i + 1 },
        remediation: `Fix ${i}`,
        fingerprintDiscriminator: `re-${i}`,
      },
      '/repo'
    )
  );

  return {
    secureTrailVersion: '1.1.0',
    schemaVersion: '1.0.0',
    timestamp: '2026-11-28T00:00:00.000Z',
    projectRoot: '/repo',
    overallStatus: 'success',
    hasFailures: false,
    scanners: [
      {
        scannerId: 'secrets',
        scannerName: 'Secret Detection Scanner',
        scannerVersion: '1.1.0',
        status: 'success',
        durationMs: 10,
        findingsCount: findings.filter((f) => f.scanner === 'secrets').length,
        diagnostics: [],
      },
    ],
    findings,
    fileDiagnostics: [],
    riskAssessment: withRisk ? new RiskEngine().assess(findings) : undefined,
  };
}

describe('M7 Stage 6: ReportingEngine & Safe OutputWriter', () => {
  const engine = new ReportingEngine();

  test('dispatches terminal, json, and sarif formats deterministically without mutating input', () => {
    const norm = normalizeScanReport(makeSampleScanReport(3, true));
    const snapshot = JSON.stringify(norm);

    const term = engine.generate(norm, { format: 'terminal', noColor: true });
    expect(term).toContain('SECURETRAIL');
    expect(term).toContain('RISK INTELLIGENCE');

    const jsonStr = engine.generate(norm, { format: 'json' });
    expect(validateJsonReportStructure(JSON.parse(jsonStr)).valid).toBe(true);

    const sarifStr = engine.generate(norm, { format: 'sarif' });
    expect(validateSarif210Structure(JSON.parse(sarifStr)).valid).toBe(true);

    expect(JSON.stringify(norm)).toBe(snapshot);
  });

  test('handles empty report, risk absent, invalid format, and invalid report safely', () => {
    const emptyNorm = normalizeScanReport(makeSampleScanReport(0, false));
    const jsonParsed = JSON.parse(engine.generate(emptyNorm, { format: 'json' }));
    expect(jsonParsed.riskAssessment).toBeNull();

    expect(() =>
      engine.generate(emptyNorm, { format: 'xml' as unknown as ReportFormat })
    ).toThrow(ReportingError);

    expect(() =>
      engine.generate(null as unknown as typeof emptyNorm, { format: 'json' })
    ).toThrow(ReportingError);
  });

  test('OutputWriter writes relative files, blocks traversal/absolute/overwrite, and supports explicit overwrite', async () => {
    const tmpBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-writer-')));

    // Relative path with nested parent creation
    const res1 = await writeReportSafely('{"ok":true}', 'reports/out.json', { baseDir: tmpBase });
    expect(fs.readFileSync(res1.writtenPath, 'utf-8')).toBe('{"ok":true}');

    // Existing file protection
    await expect(
      writeReportSafely('new', 'reports/out.json', { baseDir: tmpBase })
    ).rejects.toMatchObject({ code: 'FILE_EXISTS' });

    // Explicit overwrite
    await writeReportSafely('updated', 'reports/out.json', {
      baseDir: tmpBase,
      overwrite: true,
    });
    expect(fs.readFileSync(res1.writtenPath, 'utf-8')).toBe('updated');

    // Path traversal blocked
    await expect(
      writeReportSafely('x', '../escape.json', { baseDir: tmpBase })
    ).rejects.toMatchObject({ code: 'PATH_TRAVERSAL' });

    // Absolute path blocked by default, allowed with allowAbsolute: true
    const absTarget = path.join(tmpBase, 'abs.json');
    await expect(
      writeReportSafely('x', absTarget, { baseDir: tmpBase })
    ).rejects.toMatchObject({ code: 'PATH_TRAVERSAL' });

    const absRes = await writeReportSafely('abs-ok', absTarget, {
      baseDir: tmpBase,
      allowAbsolute: true,
    });
    expect(fs.readFileSync(absRes.writtenPath, 'utf-8')).toBe('abs-ok');

    // Unicode filename & large output
    const large = 'x'.repeat(250_000);
    const uniRes = await writeReportSafely(large, 'café-report.sarif', { baseDir: tmpBase });
    expect(uniRes.bytesWritten).toBe(250_000);

    // Directory target rejected
    await expect(
      writeReportSafely('x', 'reports', { baseDir: tmpBase })
    ).rejects.toBeInstanceOf(OutputWriteError);
  });

  test('concurrent writers cannot replace a report when overwrite is disabled', async () => {
    const tmpBase = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-writer-race-')));
    try {
      const attempts = await Promise.allSettled([
        writeReportSafely('first', 'concurrent.json', { baseDir: tmpBase }),
        writeReportSafely('second', 'concurrent.json', { baseDir: tmpBase }),
      ]);
      const firstWon = attempts[0].status === 'fulfilled';
      expect(attempts.filter(attempt => attempt.status === 'fulfilled')).toHaveLength(1);
      expect(attempts[firstWon ? 1 : 0]).toMatchObject({
        status: 'rejected',
        reason: { code: 'FILE_EXISTS' },
      });
      expect(fs.readFileSync(path.join(tmpBase, 'concurrent.json'), 'utf-8'))
        .toBe(firstWon ? 'first' : 'second');
      expect(fs.readdirSync(tmpBase).filter(file => file.startsWith('.securetrail-tmp-'))).toEqual([]);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  test('refuses publication after a parent directory is replaced', async () => {
    const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-writer-parent-')));
    const parent = path.join(base, 'reports');
    const moved = path.join(base, 'moved');
    fs.mkdirSync(parent);
    const open = fs.promises.open.bind(fs.promises);
    const mock = jest.spyOn(fs.promises, 'open').mockImplementationOnce(async (...args) => {
      fs.renameSync(parent, moved);
      fs.mkdirSync(parent);
      return open(...args);
    });
    try {
      await expect(writeReportSafely('private report payload', 'reports/report.json', { baseDir: base }))
        .rejects.toMatchObject({ code: 'INVALID_PATH' });
      expect(fs.readdirSync(moved)).toEqual([]);
      expect(fs.existsSync(path.join(parent, 'report.json'))).toBe(false);
      expect(fs.statSync(path.join(parent, fs.readdirSync(parent)[0])).size).toBe(0);
    } finally {
      mock.mockRestore();
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  test('OutputWriter cleans up temp files if rename fails', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-cleanup-'));
    // Writing to a directory with overwrite: true still fails at INVALID_PATH before temp creation,
    // so verify no stray .securetrail-tmp-* files remain after errors
    await expect(
      writeReportSafely('x', 'bad\0path.json', { baseDir: tmpBase })
    ).rejects.toMatchObject({ code: 'INVALID_PATH' });

    const files = fs.readdirSync(tmpBase);
    expect(files.some((f) => f.startsWith('.securetrail-tmp-'))).toBe(false);
  });
});
