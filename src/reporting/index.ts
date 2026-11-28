// src/reporting/index.ts
export { ReportingEngine, ReportingError } from './reportingEngine';
export type { ReportingErrorCode } from './reportingEngine';
export { writeReportSafely, OutputWriteError } from './outputWriter';
export type { OutputWriteErrorCode, WriteReportOptions, WriteReportResult } from './outputWriter';
export { normalizeScanReport, REPORT_FORMAT_SCHEMA_VERSION } from './normalizers/reportNormalizer';
export { formatTerminalReport } from './reporters/terminal/terminalReporter';
export {
  formatJsonReport,
  buildJsonReportObject,
  validateJsonReportStructure,
} from './reporters/json/jsonReporter';
export {
  formatSarifReport,
  buildSarifReportObject,
  validateSarif210Structure,
} from './reporters/sarif/sarifReporter';
export { normalizeReportPath, toSarifUri } from './utils/pathNormalizer';
export { sanitizeReportText, stripTerminalControlChars } from './utils/redactionGuard';
export type {
  ReportFormat,
  ReportingOptions,
  NormalizedLocation,
  NormalizedFinding,
  NormalizedScannerStatus,
  NormalizedDiagnostic,
  NormalizedRiskAssessment,
  ReportSummary,
  NormalizedReport,
  JsonReportV1,
} from './types';
