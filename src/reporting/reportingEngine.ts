// src/reporting/reportingEngine.ts
// Unified ReportingEngine dispatching NormalizedReport to Terminal, JSON, or SARIF 2.1.0.

import { ScanReport } from '../core/engine/scanContext';
import { sanitizeErrorMessage } from '../utils/redaction/redactor';
import { normalizeScanReport } from './normalizers/reportNormalizer';
import { formatJsonReport } from './reporters/json/jsonReporter';
import { formatSarifReport } from './reporters/sarif/sarifReporter';
import { formatTerminalReport } from './reporters/terminal/terminalReporter';
import { NormalizedReport, ReportFormat, ReportingOptions } from './types';

export type ReportingErrorCode =
  | 'UNSUPPORTED_FORMAT'
  | 'INVALID_REPORT'
  | 'SERIALIZATION_ERROR';

export class ReportingError extends Error {
  public readonly code: ReportingErrorCode;

  constructor(code: ReportingErrorCode, message: string) {
    super(sanitizeErrorMessage(message));
    this.name = 'ReportingError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const SUPPORTED_FORMATS = new Set<ReportFormat>(['terminal', 'json', 'sarif']);

export class ReportingEngine {
  /**
   * Generate a formatted report string from an immutable NormalizedReport.
   */
  public generate(report: NormalizedReport, options: ReportingOptions): string {
    if (
      !report ||
      typeof report !== 'object' ||
      report.schemaVersion !== '1.0.0' ||
      !Array.isArray(report.findings)
    ) {
      throw new ReportingError(
        'INVALID_REPORT',
        'Invalid NormalizedReport: expected schemaVersion "1.0.0" and findings array.'
      );
    }

    if (!options || !SUPPORTED_FORMATS.has(options.format)) {
      throw new ReportingError(
        'UNSUPPORTED_FORMAT',
        `Unsupported reporting format "${String(options?.format)}". Expected terminal, json, or sarif.`
      );
    }

    try {
      switch (options.format) {
        case 'terminal':
          return formatTerminalReport(report, options);
        case 'json':
          return formatJsonReport(report, { pretty: true });
        case 'sarif':
          return formatSarifReport(report);
      }
    } catch (err) {
      if (err instanceof ReportingError) throw err;
      throw new ReportingError(
        'SERIALIZATION_ERROR',
        `Failed to serialize ${options.format} report: ${sanitizeErrorMessage(err)}`
      );
    }
  }

  /**
   * Normalize a ScanReport and generate the requested format in one step.
   */
  public generateFromScanReport(scanReport: ScanReport, options: ReportingOptions): string {
    if (!scanReport || typeof scanReport !== 'object' || !Array.isArray(scanReport.findings)) {
      throw new ReportingError('INVALID_REPORT', 'Invalid ScanReport provided to ReportingEngine.');
    }
    const normalized = normalizeScanReport(scanReport);
    return this.generate(normalized, options);
  }
}
