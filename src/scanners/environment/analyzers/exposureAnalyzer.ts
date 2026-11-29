// src/scanners/environment/analyzers/exposureAnalyzer.ts
// Implements ENV-001 through ENV-006: .gitignore, Git tracking, unexpected prod file,
// hardcoded credentials (reusing SecretScanner detectors), file permissions, and template strategy.

import * as fs from 'fs';
import * as path from 'path';
import { ScannerDiagnostic } from '../../../core/engine/scanContext';
import { RawFinding } from '../../../core/findings/finding';
import { findGitRoot, GitFileStatus, inspectGitContext } from '../../../utils/git/gitContext';
import { detectConnectionStrings } from '../../secrets/detectors/connectionStringDetector';
import { detectPrivateKeys } from '../../secrets/detectors/privateKeyDetector';
import { detectProviderSecrets } from '../../secrets/detectors/providerPatterns';
import { isPlaceholderValue } from '../../secrets/utils/contextAnalyzer';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo } from '../types';

function isCoveredByGitignoreLines(
  gitignoreLines: readonly string[],
  basename: string,
  relFromGitignoreDir: string
): boolean {
  return gitignoreLines.some((line) => {
    if (line.startsWith('!')) return false;
    const normLine = line.replace(/^\//, '');
    if (normLine === basename || normLine === relFromGitignoreDir) return true;
    if (normLine === '.env*' || normLine === '*.env' || normLine === '.env.*') return true;
    if (normLine.startsWith('.env') && basename.startsWith('.env') && !normLine.includes('.example')) {
      return basename === normLine || normLine.endsWith('*');
    }
    return false;
  });
}

function isCoveredByEnclosingGitignores(
  projectRoot: string,
  envFilePath: string,
  envBasename: string,
  gitRoot: string | null
): boolean {
  const stopDir = gitRoot ? path.resolve(gitRoot) : path.resolve(projectRoot);
  let current = path.resolve(path.dirname(envFilePath));

  while (true) {
    const gitignorePath = path.join(current, '.gitignore');
    if (fs.existsSync(gitignorePath)) {
      try {
        const lines = fs
          .readFileSync(gitignorePath, 'utf-8')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'));
        const relFromDir = path.relative(current, envFilePath).replace(/\\/g, '/');
        if (isCoveredByGitignoreLines(lines, envBasename, relFromDir)) {
          return true;
        }
      } catch {
        // Ignore unreadable .gitignore
      }
    }

    if (current === stopDir) break;
    const parent = path.dirname(current);
    if (parent === current) break;
    // Do not walk above stopDir if projectRoot was outside gitRoot
    const relToStop = path.relative(stopDir, parent);
    if (relToStop.startsWith('..') || path.isAbsolute(relToStop)) break;
    current = parent;
  }

  return false;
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

  const gitRoot = findGitRoot(projectRoot);
  const gitCtx = await inspectGitContext(
    projectRoot,
    nonExampleFiles.map((f) => f.relPath)
  );
  for (const w of gitCtx.warnings) {
    diagnostics.push({
      level: 'info',
      code: 'GIT_CONTEXT_UNAVAILABLE',
      message: w,
    });
  }

  for (const envFile of nonExampleFiles) {
    const gitStatus: GitFileStatus = gitCtx.getStatus(envFile.relPath);
    const coveredByGitignore =
      gitCtx.isGitRepo && gitCtx.gitAvailable && gitStatus !== 'unknown'
        ? gitStatus === 'ignored' ||
          (gitStatus === 'tracked' &&
            isCoveredByEnclosingGitignores(projectRoot, envFile.filePath, envFile.basename, gitRoot))
        : isCoveredByEnclosingGitignores(projectRoot, envFile.filePath, envFile.basename, gitRoot);

    if (!coveredByGitignore) {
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
        metadata: { gitStatus },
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
        const isLocalIgnored = gitStatus === 'ignored';
        const remediation =
          gitStatus === 'tracked'
            ? 'Remove this file from Git tracking ("git rm --cached <file>"), add it to .gitignore, rotate exposed credentials immediately, and inject secrets via a secret manager.'
            : isLocalIgnored
              ? 'Keep this file out of version control (currently Git-ignored), verify it was never committed to Git history, and prefer a secret manager for production deployments.'
              : 'Ensure this file is covered by .gitignore before committing and inject production secrets via a secret manager.';
        findings.push({
          ruleId: rule.id,
          scanner: 'environment',
          title: isLocalIgnored
            ? 'Local Git-ignored environment file contains credentials'
            : 'Environment file contains hardcoded credentials',
          description: isLocalIgnored
            ? `"${entry.key}" in ${envFile.relPath} contains a credential matching ${secretMatches[0].title}. The file is currently Git-ignored (verify it was never committed to Git history).`
            : `"${entry.key}" in ${envFile.relPath} contains a credential matching ${secretMatches[0].title}.`,
          severity: isLocalIgnored ? 'info' : rule.defaultSeverity,
          confidence: isLocalIgnored ? 'low' : 'high',
          location: { file: envFile.filePath, startLine: entry.line },
          evidence: `${entry.key}=[REDACTED]`,
          remediation,
          fingerprintDiscriminator: `${envFile.relPath}:${entry.key}`,
          metadata: { gitStatus, isLocalOnly: isLocalIgnored },
        });
      }
    }
  }

  // ENV-002: Check if sensitive env files are actively tracked by Git
  for (const envFile of nonExampleFiles) {
    if (gitCtx.getStatus(envFile.relPath) === 'tracked') {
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
        metadata: { gitStatus: 'tracked' },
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
