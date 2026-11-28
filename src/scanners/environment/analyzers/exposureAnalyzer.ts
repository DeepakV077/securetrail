// src/scanners/environment/analyzers/exposureAnalyzer.ts
// Implements ENV-001 through ENV-006: .gitignore, Git tracking, unexpected prod file,
// hardcoded credentials (reusing SecretScanner detectors), file permissions, and template strategy.

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { ScannerDiagnostic } from '../../../core/engine/scanContext';
import { RawFinding } from '../../../core/findings/finding';
import { sanitizeErrorMessage } from '../../../utils/redaction/redactor';
import { detectConnectionStrings } from '../../secrets/detectors/connectionStringDetector';
import { detectPrivateKeys } from '../../secrets/detectors/privateKeyDetector';
import { detectProviderSecrets } from '../../secrets/detectors/providerPatterns';
import { isPlaceholderValue } from '../../secrets/utils/contextAnalyzer';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo } from '../types';

function checkGitTrackedFiles(
  projectRoot: string,
  relPaths: readonly string[]
): Promise<{ tracked: Set<string>; diagnostic?: ScannerDiagnostic }> {
  return new Promise((resolve) => {
    const gitDir = path.join(projectRoot, '.git');
    if (!fs.existsSync(gitDir) || relPaths.length === 0) {
      resolve({ tracked: new Set() });
      return;
    }

    execFile(
      'git',
      ['ls-files', '--', ...relPaths],
      { cwd: projectRoot, timeout: 5000, windowsHide: true },
      (err, stdout) => {
        if (err) {
          const code = (err as NodeJS.ErrnoException).code;
          resolve({
            tracked: new Set(),
            diagnostic: {
              level: 'info',
              code: code === 'ENOENT' ? 'GIT_NOT_FOUND' : 'GIT_LS_FILES_FAILED',
              message:
                code === 'ENOENT'
                  ? 'Git executable not found; could not verify whether .env files are tracked.'
                  : `Could not check Git tracking status: ${sanitizeErrorMessage(err)}`,
            },
          });
          return;
        }
        const tracked = new Set(
          stdout
            .split(/\r?\n/)
            .map((l) => l.trim().replace(/\\/g, '/'))
            .filter(Boolean)
        );
        resolve({ tracked });
      }
    );
  });
}

function isCoveredByGitignore(gitignoreLines: readonly string[], basename: string, relPath: string): boolean {
  return gitignoreLines.some((line) => {
    if (line.startsWith('!')) return false;
    if (line === basename || line === relPath) return true;
    if (line === '.env*' || line === '*.env' || line === '.env.*') return true;
    if (line.startsWith('.env') && basename.startsWith('.env') && !line.includes('.example')) {
      return basename === line || line.endsWith('*');
    }
    return false;
  });
}

export async function analyzeEnvExposure(
  projectRoot: string,
  envFiles: readonly EnvFileInfo[]
): Promise<{
  findings: RawFinding[];
  diagnostics: ScannerDiagnostic[];
  knownSecrets: string[];
}> {
  const findings: RawFinding[] = [];
  const diagnostics: ScannerDiagnostic[] = [];
  const knownSecrets: string[] = [];

  const nonExampleFiles = envFiles.filter((f) => f.kind !== 'example');
  const exampleFiles = envFiles.filter((f) => f.kind === 'example');

  // ENV-001: .gitignore coverage
  const gitignorePath = path.join(projectRoot, '.gitignore');
  const hasGitignore = fs.existsSync(gitignorePath);
  const gitignoreLines = hasGitignore
    ? fs
        .readFileSync(gitignorePath, 'utf-8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#'))
    : [];

  for (const envFile of nonExampleFiles) {
    if (!hasGitignore || !isCoveredByGitignore(gitignoreLines, envFile.basename, envFile.relPath)) {
      const rule = ENVIRONMENT_RULE_MAP.get('ENV-001')!;
      findings.push({
        ruleId: rule.id,
        scanner: 'environment',
        title: 'Environment file not covered by .gitignore',
        description: `${envFile.relPath} is not excluded in .gitignore and may be committed accidentally.`,
        severity: rule.defaultSeverity,
        confidence: 'high',
        location: { file: envFile.filePath, startLine: 1 },
        remediation: rule.remediation,
        fingerprintDiscriminator: envFile.relPath,
      });
    }

    // ENV-003: Unexpected production env file location
    if (
      envFile.kind === 'production' &&
      (envFile.relPath.includes('/') &&
        /(?:^|\/)(?:public|static|assets|src|dist|build)\//i.test(envFile.relPath))
    ) {
      const rule = ENVIRONMENT_RULE_MAP.get('ENV-003')!;
      findings.push({
        ruleId: rule.id,
        scanner: 'environment',
        title: 'Production environment file in unexpected location',
        description: `Production env file "${envFile.relPath}" is inside a source or public asset directory.`,
        severity: rule.defaultSeverity,
        confidence: 'high',
        location: { file: envFile.filePath, startLine: 1 },
        remediation: rule.remediation,
        fingerprintDiscriminator: envFile.relPath,
      });
    }

    // ENV-005: Permissive file permissions (POSIX only; Windows ACLs don't map cleanly to mode bits)
    if (process.platform !== 'win32') {
      try {
        const stat = fs.lstatSync(envFile.filePath);
        if ((stat.mode & 0o077) !== 0) {
          const rule = ENVIRONMENT_RULE_MAP.get('ENV-005')!;
          findings.push({
            ruleId: rule.id,
            scanner: 'environment',
            title: 'Permissive environment file permissions',
            description: `${envFile.relPath} has group/world permissions (${(stat.mode & 0o777).toString(8)}).`,
            severity: rule.defaultSeverity,
            confidence: 'high',
            location: { file: envFile.filePath, startLine: 1 },
            remediation: rule.remediation,
            fingerprintDiscriminator: envFile.relPath,
          });
        }
      } catch {
        // Ignore stat failures already handled by safeFs
      }
    }

    // ENV-004: Hardcoded credentials inside .env (reusing SecretScanner detectors)
    for (const entry of envFile.entries) {
      if (!entry.value || isPlaceholderValue(entry.value)) continue;
      const lineStr = `${entry.key}=${entry.value}`;
      const secretMatches = [
        ...detectProviderSecrets([lineStr]),
        ...detectConnectionStrings([lineStr]),
        ...detectPrivateKeys([lineStr]),
      ];

      if (secretMatches.length > 0) {
        knownSecrets.push(entry.value);
        const rule = ENVIRONMENT_RULE_MAP.get('ENV-004')!;
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: 'Environment file contains hardcoded credentials',
          description: `"${entry.key}" in ${envFile.relPath} contains a credential matching ${secretMatches[0].title}.`,
          severity: rule.defaultSeverity,
          confidence: 'high',
          location: { file: envFile.filePath, startLine: entry.line },
          evidence: `${entry.key}=[REDACTED]`,
          remediation: rule.remediation,
          fingerprintDiscriminator: `${envFile.relPath}:${entry.key}`,
        });
      }
    }
  }

  // ENV-002: Check if sensitive env files are actively tracked by Git
  const gitRes = await checkGitTrackedFiles(
    projectRoot,
    nonExampleFiles.map((f) => f.relPath)
  );
  if (gitRes.diagnostic) diagnostics.push(gitRes.diagnostic);

  for (const envFile of nonExampleFiles) {
    if (gitRes.tracked.has(envFile.relPath)) {
      const rule = ENVIRONMENT_RULE_MAP.get('ENV-002')!;
      findings.push({
        ruleId: rule.id,
        scanner: 'environment',
        title: 'Sensitive environment file tracked by Git',
        description: `${envFile.relPath} is tracked in Git history and index, exposing its contents to repository collaborators.`,
        severity: rule.defaultSeverity,
        confidence: 'high',
        location: { file: envFile.filePath, startLine: 1 },
        remediation: rule.remediation,
        fingerprintDiscriminator: envFile.relPath,
      });
    }
  }

  // ENV-006: Non-example env files present without any .env.example/.env.template
  if (nonExampleFiles.length > 0 && exampleFiles.length === 0) {
    const rule = ENVIRONMENT_RULE_MAP.get('ENV-006')!;
    findings.push({
      ruleId: rule.id,
      scanner: 'environment',
      title: 'Missing environment template (.env.example)',
      description: 'Environment files exist in the project without a .env.example or .env.template file.',
      severity: rule.defaultSeverity,
      confidence: 'medium',
      location: { file: nonExampleFiles[0].filePath, startLine: 1 },
      remediation: rule.remediation,
      fingerprintDiscriminator: 'missing-env-example',
    });
  }

  return { findings, diagnostics, knownSecrets };
}
