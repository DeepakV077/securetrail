// src/core/errors/scanErrors.ts
// Typed error hierarchy for SecureTrail core engine and filesystem operations.

import { sanitizeErrorMessage } from '../../utils/redaction/redactor';

export class ScanError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(sanitizeErrorMessage(message));
    this.name = 'ScanError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class PathBoundaryError extends ScanError {
  public readonly targetPath: string;

  constructor(targetPath: string, reason: string) {
    super('PATH_BOUNDARY_VIOLATION', `Path boundary check failed for "${targetPath}": ${reason}`);
    this.name = 'PathBoundaryError';
    this.targetPath = targetPath;
  }
}

export class ScannerTimeoutError extends ScanError {
  public readonly scannerId: string;
  public readonly timeoutMs: number;

  constructor(scannerId: string, timeoutMs: number) {
    super('SCANNER_TIMEOUT', `Scanner "${scannerId}" timed out after ${timeoutMs}ms`);
    this.name = 'ScannerTimeoutError';
    this.scannerId = scannerId;
    this.timeoutMs = timeoutMs;
  }
}

export class ScannerCancelledError extends ScanError {
  public readonly scannerId: string;

  constructor(scannerId: string, reason?: string) {
    super(
      'SCANNER_CANCELLED',
      reason ? `Scanner "${scannerId}" was cancelled: ${reason}` : `Scanner "${scannerId}" was cancelled`
    );
    this.name = 'ScannerCancelledError';
    this.scannerId = scannerId;
  }
}

export class ConfigError extends ScanError {
  public readonly configPath?: string;

  constructor(message: string, configPath?: string) {
    super('CONFIG_ERROR', message);
    this.name = 'ConfigError';
    this.configPath = configPath;
  }
}
