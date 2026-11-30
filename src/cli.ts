#!/usr/bin/env node
// src/cli.ts

import * as fs from 'fs';
import * as path from 'path';
import { Command } from 'commander';
import chalk from 'chalk';
import { analyze } from './analyzer';
import { findWorkspaceRoots } from './frameworks/detector';
import { printTableReport } from './reporter/tableReporter';
import { printJsonReport } from './reporter/jsonReporter';
import { generateSarifReport, printSarifReport } from './reporter/sarifReporter';
import { Framework, SUPPORTED_FRAMEWORKS } from './types';
import {
  ConfigError,
  createDefaultScannerRegistry,
  listRegisteredServices,
  loadScanConfig,
  redactConfigObject,
  ScanEngine,
  ScanError,
  ScannerCategory,
  SEVERITY_ORDER,
  Severity,
} from './core';
import { RemediationPriority } from './risk/types';
import {
  normalizeScanReport,
  OutputWriteError,
  ReportFormat,
  ReportingEngine,
  ReportingError,
  writeReportSafely,
} from './reporting';
import { sanitizeErrorMessage } from './utils/redaction/redactor';
import { SECURETRAIL_VERSION } from './core/version';

const program = new Command();

program
  .name('securetrail')
  .description(
    'SecureTrail — An open-source security scanning CLI for developers (secrets, environment, dependencies, SAST, and risk intelligence)'
  )
  .version(SECURETRAIL_VERSION)
  .exitOverride((err) => {
    if (
      err.code === 'commander.helpDisplayed' ||
      err.code === 'commander.help' ||
      err.code === 'commander.version'
    ) {
      process.exit(0);
    }
    process.exit(2);
  })
  .addHelpText(
    'after',
    `
Examples:
  $ securetrail scan .
  $ securetrail risk .
  $ securetrail services
  $ securetrail config validate
  $ securetrail config show
  $ securetrail scan . --format json

Exit Codes:
  0  Scan completed with no blocking findings
  1  Blocking findings detected, or scan failed/incomplete (with --fail-on-incomplete)
  2  Invalid CLI arguments, invalid configuration, or execution error
`
  );

program
  .command('check [root]', { isDefault: true })
  .description('Analyze environment variables in a project (legacy env-only check; prefer "scan")')
  .option('-e, --env-file <path>', 'Path to .env file (default: auto-detected)')
  .option('-x, --env-example <path>', 'Path to .env.example file')
  .option('-f, --framework <name>', `Framework: ${SUPPORTED_FRAMEWORKS.filter((f) => f !== 'unknown').join('|')}`)
  .option('-o, --output <format>', 'Output format: table|json|sarif (default: table)')
  .option('--output-file <path>', 'Write a legacy SARIF report to a file')
  .option('--overwrite', 'Allow overwriting an existing output file')
  .option('--fail-on <items>', 'Comma-separated: dead,missing,empty,duplicates,security,warnings', 'missing')
  .option('--include <globs>', 'Comma-separated glob patterns to include')
  .option('--exclude <dirs>', 'Comma-separated dirs to exclude')
  .option('--monorepo', 'Scan all workspace packages')
  .option('-q, --quiet', 'Suppress healthy variable list')
  .action(async (root: string | undefined, options) => {
    // Reject genuinely unknown command names (e.g. `securetrail bogus`) while preserving
    // `securetrail`, `securetrail .`, `securetrail ./dir`, and `securetrail check [root]`.
    if (
      root !== undefined &&
      process.argv[2] !== 'check' &&
      !root.startsWith('.') &&
      !root.includes('/') &&
      !root.includes('\\') &&
      !fs.existsSync(path.resolve(root))
    ) {
      console.error(
        chalk.red(
          `\n  ✖ [UNKNOWN_COMMAND] Unknown command "${root}". Run "securetrail --help" to see available commands.\n`
        )
      );
      process.exit(2);
    }

    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();
    const rawFormat = String(options.output ?? 'table').toLowerCase();
    if (!['table', 'terminal', 'json', 'sarif'].includes(rawFormat)) {
      console.error(
        chalk.red(`\n  ✖ [UNSUPPORTED_FORMAT] Unsupported output format "${String(options.output)}". Expected table, json, or sarif.\n`)
      );
      process.exit(2);
    }
    const outputFormat = (rawFormat === 'terminal' ? 'table' : rawFormat) as 'table' | 'json' | 'sarif';
    if (options.outputFile !== undefined && (outputFormat !== 'sarif' || options.monorepo)) {
      console.error('[INVALID_OPTION] --output-file requires SARIF output for a single project.');
      process.exit(2);
    }
    const failOn = (options.failOn as string).split(',').map((s: string) => s.trim());

    try {
      // Monorepo: scan each workspace package
      const roots = options.monorepo
        ? findWorkspaceRoots(projectRoot)
        : [projectRoot];

      if (roots.length > 1) {
        console.log(chalk.cyan(`\n  📁 Monorepo: scanning ${roots.length} packages\n`));
      }

      let anyFailed = false;

      for (const scanRoot of roots) {
        if (roots.length > 1) {
          console.log(chalk.bold(`  📦 ${scanRoot}\n`));
        }

        if (
          options.framework &&
          !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
        ) {
          console.error(
            chalk.red(
              `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
            )
          );
          process.exit(2);
        }

        const result = await analyze({
          root: scanRoot,
          envFile: options.envFile,
          envExampleFile: options.envExample,
          framework: options.framework as Framework | undefined,
          outputFormat,
          failOn: failOn as ('dead' | 'missing' | 'empty' | 'duplicates' | 'security' | 'warnings')[],
          quiet: options.quiet ?? false,
          include: options.include?.split(','),
          exclude: options.exclude?.split(','),
          monorepo: options.monorepo ?? false,
        });

        if (outputFormat === 'json') {
          printJsonReport(result);
        } else if (outputFormat === 'sarif') {
          if (options.outputFile !== undefined) {
            const rendered = JSON.stringify(generateSarifReport(result), null, 2) + '\n';
            await writeReportSafely(rendered, options.outputFile, { overwrite: Boolean(options.overwrite) });
          } else {
            printSarifReport(result);
          }
        } else {
          printTableReport(result, options.quiet);
        }

        const failed =
          (failOn.includes('dead') && result.dead.length > 0) ||
          (failOn.includes('missing') && result.missing.length > 0) ||
          (failOn.includes('empty') && result.empty.length > 0) ||
          (failOn.includes('duplicates') && result.duplicates.length > 0) ||
          (failOn.includes('security') && result.securityIssues.some(s => s.severity === 'critical')) ||
          (failOn.includes('warnings') && result.warnings.some(w => w.severity === 'error'));

        if (failed) anyFailed = true;
      }

      if (anyFailed) process.exit(1);

    } catch (err) {
      console.error(chalk.red('\n  ✖ Error running securetrail:'));
      console.error(chalk.dim(`  ${sanitizeErrorMessage(err)}\n`));
      process.exit(2);
    }
  });

program
  .command('list [root]')
  .description('List all env vars found in .env and source code')
  .option('-e, --env-file <path>', 'Path to .env file')
  .option('-f, --framework <name>', `Framework override: ${SUPPORTED_FRAMEWORKS.filter((f) => f !== 'unknown').join('|')}`)
  .action(async (root: string | undefined, options) => {
    // Reject genuinely unknown command names (e.g. `securetrail bogus`) while preserving
    // `securetrail`, `securetrail .`, `securetrail ./dir`, and `securetrail check [root]`.
    if (
      root !== undefined &&
      process.argv[2] !== 'check' &&
      !root.startsWith('.') &&
      !root.includes('/') &&
      !root.includes('\\') &&
      !fs.existsSync(path.resolve(root))
    ) {
      console.error(
        chalk.red(
          `\n  ✖ [UNKNOWN_COMMAND] Unknown command "${root}". Run "securetrail --help" to see available commands.\n`
        )
      );
      process.exit(2);
    }

    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();
    const result = await analyze({
      root: projectRoot,
      envFile: options.envFile,
      framework: options.framework as Framework | undefined,
    });

    console.log(chalk.bold('\n  Declared in .env:'));
    for (const v of result.allDeclared) {
      const tag = v.value === '' || v.value === undefined
        ? chalk.red(' (empty)')
        : '';
      console.log(chalk.dim(`    ${v.key}`) + tag);
    }

    console.log(chalk.bold('\n  Found in source code:'));
    const uniqueUsed = [...new Set(result.allUsages.filter(u => !u.isDynamic).map(u => u.key))];
    for (const key of uniqueUsed) console.log(chalk.dim(`    ${key}`));
    console.log('');
  });

function resolveFormatAndOutput(
  formatOpt: string | undefined,
  outputOpt: string | undefined
): { format: ReportFormat; outputFile?: string } {
  const formatAliases: Record<string, ReportFormat> = {
    terminal: 'terminal',
    table: 'terminal',
    json: 'json',
    sarif: 'sarif',
  };

  let rawFormat = formatOpt;
  let outputFile = outputOpt;

  // Backward compatibility: if --format was omitted and --output is a known format name (e.g. --output json),
  // treat --output as format and write to stdout.
  if (!rawFormat && outputOpt && formatAliases[outputOpt.toLowerCase()]) {
    rawFormat = outputOpt;
    outputFile = undefined;
  }

  const normalizedKey = (rawFormat ?? 'terminal').toLowerCase();
  const format = formatAliases[normalizedKey];
  if (!format) {
    throw new ReportingError(
      'UNSUPPORTED_FORMAT',
      `Unsupported reporting format "${String(rawFormat)}". Expected terminal, json, or sarif.`
    );
  }

  return { format, outputFile };
}

interface SharedScanCommandParams {
  commandName: 'scan' | 'risk';
  projectRoot: string;
  scanners?: ScannerCategory[];
  disabledScanners?: ScannerCategory[];
  configPath?: string;
  ignoreProjectConfig?: boolean;
  gitHistory?: boolean;
  offline?: boolean;
  risk: boolean;
  formatOpt?: string;
  outputOpt?: string;
  overwrite?: boolean;
  noColor?: boolean;
  verbose?: boolean;
  quiet?: boolean;
  minPriority?: RemediationPriority;
  failOnSeverity?: Severity;
  failOnIncomplete?: boolean;
}

function writeStdoutAndWait(data: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (err: NodeJS.ErrnoException) => {
      process.stdout.removeListener('error', onError);
      if (err.code === 'EPIPE') {
        resolve();
        return;
      }
      reject(err);
    };
    process.stdout.once('error', onError);
    process.stdout.write(data, (err?: Error | null) => {
      process.stdout.removeListener('error', onError);
      if (err && (err as NodeJS.ErrnoException).code !== 'EPIPE') {
        reject(err);
        return;
      }
      resolve();
    });
  });
}

function validateScanRoot(rawRoot: string | undefined): string {
  if (rawRoot !== undefined && rawRoot.trim() === '') {
    throw new ScanError('INVALID_ROOT', 'Scan root path cannot be empty.');
  }
  const resolved = path.resolve(rawRoot || process.cwd());
  let stat: fs.Stats;
  try {
    stat = fs.statSync(resolved);
  } catch (err) {
    throw new ScanError(
      'INVALID_ROOT',
      `Scan root "${rawRoot || resolved}" does not exist or cannot be accessed: ${(err as Error).message}`
    );
  }
  if (!stat.isDirectory()) {
    throw new ScanError(
      'INVALID_ROOT',
      `Scan root "${rawRoot || resolved}" is not a directory.`
    );
  }
  return resolved;
}

async function executeScanAndReport(params: SharedScanCommandParams): Promise<void> {
  const registry = createDefaultScannerRegistry();
  try {
    const validatedRoot = validateScanRoot(params.projectRoot);
    const { format, outputFile } = resolveFormatAndOutput(params.formatOpt, params.outputOpt);

    let effectiveScanners = params.scanners;
    if (!effectiveScanners && params.disabledScanners && params.disabledScanners.length > 0) {
      const loaded = loadScanConfig(validatedRoot, {
        configPath: params.configPath,
        ignoreProjectConfig: params.ignoreProjectConfig,
      });
      const disabled = new Set(params.disabledScanners);
      effectiveScanners = loaded.scanners.filter((s) => !disabled.has(s));
    }

    const report = await new ScanEngine(registry).run({
      root: validatedRoot,
      ...(effectiveScanners ? { scanners: effectiveScanners } : {}),
      configPath: params.configPath,
      ignoreProjectConfig: params.ignoreProjectConfig,
      gitHistory: Boolean(params.gitHistory),
      offline: Boolean(params.offline),
      risk: params.risk,
    });

    const normalized = normalizeScanReport(report);
    const rendered = new ReportingEngine().generate(normalized, {
      format,
      noColor: Boolean(params.noColor),
      verbose: Boolean(params.verbose),
      ...(params.minPriority ? { minPriority: params.minPriority } : {}),
    });

    if (outputFile) {
      await writeReportSafely(rendered, outputFile, {
        baseDir: process.cwd(),
        overwrite: Boolean(params.overwrite),
      });
      if (format === 'terminal' && !params.quiet) {
        console.error(`Report written to ${outputFile}`);
      }
    } else {
      await writeStdoutAndWait(rendered + '\n');
    }

    let hasBlockingFinding = false;
    if (params.failOnSeverity) {
      const thresholdScore = SEVERITY_ORDER[params.failOnSeverity];
      hasBlockingFinding = report.findings.some(
        (f) => !f.suppression?.suppressed && SEVERITY_ORDER[f.severity] >= thresholdScore
      );
    }

    const hasIncompleteCoverage =
      Boolean(params.failOnIncomplete) &&
      (report.overallStatus !== 'success' || report.coverage?.isComplete === false ||
        report.scanners.some(
          (r) => r.diagnostics.some((d) => d.code === 'VULN_LOOKUP_OFFLINE' || d.code === 'VULN_LOOKUP_DISABLED' ||
              d.code?.endsWith('_SCANNER_DISABLED')) ||
            (r.status !== 'success' &&
            (r.status !== 'skipped' ||
              r.diagnostics.some((d) => d.code === 'SCANNER_NOT_REGISTERED')))
        ));

    if (
      report.hasFailures ||
      report.riskAssessment?.status === 'failed' ||
      hasBlockingFinding ||
      hasIncompleteCoverage
    ) {
      process.exit(1);
    }
  } catch (err) {
    if (
      err instanceof ReportingError ||
      err instanceof OutputWriteError ||
      err instanceof ConfigError ||
      err instanceof ScanError
    ) {
      console.error(chalk.red(`\n  ✖ [${err.code}] ${err.message}\n`));
      process.exit(2);
    }
    console.error(chalk.red(`\n  ✖ Error running securetrail ${params.commandName}:`));
    console.error(chalk.dim(`  ${sanitizeErrorMessage(err)}\n`));
    process.exit(2);
  }
}

program
  .command('scan [root]')
  .description('Run unified security scanners (secrets, environment, dependencies, sast, or all)')
  .option('--secrets', 'Enable Secret Detection scanner')
  .option('--environment', 'Enable Environment Security scanner')
  .option('--dependencies', 'Enable Dependency Vulnerability scanner')
  .option('--no-dependencies', 'Disable Dependency Vulnerability scanner')
  .option('--sast', 'Enable opt-in SAST scanner')
  .option('--no-sast', 'Disable SAST scanner')
  .option('--scanner <list>', 'Comma-separated scanners: secrets,environment,dependencies,sast')
  .option('--offline', 'Run without external vulnerability network lookups')
  .option('--all', 'Enable all available scanners (including SAST)')
  .option('--risk', 'Run opt-in Risk Assessment & Security Intelligence Engine')
  .option('--git-history', 'Enable opt-in Git history scanning for secrets')
  .option('-c, --config <path>', 'Path to .securetrailrc.json config file')
  .option('--ignore-project-config', 'Ignore repository-local .securetrailrc.json and .securetrailignore')
  .option('--format <format>', 'Report format: terminal|json|sarif (default: terminal)')
  .option('-o, --output <pathOrFormat>', 'Output file path (or legacy format: terminal|json|sarif)')
  .option('--overwrite', 'Allow overwriting an existing output file')
  .option('--no-color', 'Disable ANSI colors in terminal output')
  .option('--verbose', 'Show detailed findings and remediations in terminal output')
  .option('--fail-on <severity>', 'Fail threshold: critical|high|medium|low|info', 'high')
  .option('--fail-on-incomplete', 'Exit with code 1 if any required scanner is partial, failed, timed out, or unregistered')
  .option('-q, --quiet', 'Suppress informational diagnostics')
  .action(async (root: string | undefined, options) => {
    // Reject genuinely unknown command names (e.g. `securetrail bogus`) while preserving
    // `securetrail`, `securetrail .`, `securetrail ./dir`, and `securetrail check [root]`.
    if (
      root !== undefined &&
      process.argv[2] !== 'check' &&
      !root.startsWith('.') &&
      !root.includes('/') &&
      !root.includes('\\') &&
      !fs.existsSync(path.resolve(root))
    ) {
      console.error(
        chalk.red(
          `\n  ✖ [UNKNOWN_COMMAND] Unknown command "${root}". Run "securetrail --help" to see available commands.\n`
        )
      );
      process.exit(2);
    }

    const rawThreshold = String(options.failOn ?? 'high').toLowerCase() as Severity;
    if (!(rawThreshold in SEVERITY_ORDER)) {
      console.error(
        chalk.red(`\n  ✖ [INVALID_OPTION] Invalid --fail-on severity "${String(options.failOn)}". Expected critical|high|medium|low|info.\n`)
      );
      process.exit(2);
    }

    if (root !== undefined && root.trim() === '') {
      console.error(chalk.red('\n  ✖ [INVALID_ROOT] Scan root path cannot be empty.\n'));
      process.exit(2);
    }
    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();

    let explicitScanners: ScannerCategory[] | undefined;
    if (options.scanner !== undefined) {
      const registry = createDefaultScannerRegistry();
      const validIds = new Set<string>(registry.list().map((s) => s.id));
      const rawList = String(options.scanner)
        .split(',')
        .map((s) => s.trim());
      if (rawList.length === 0 || rawList.some((s) => s.length === 0)) {
        console.error(
          chalk.red(`\n  ✖ [INVALID_OPTION] Empty scanner name in --scanner "${String(options.scanner)}". Valid scanners: ${Array.from(validIds).join(', ')}.\n`)
        );
        process.exit(2);
      }
      const seenScanners = new Set<string>();
      for (const s of rawList) {
        if (!validIds.has(s)) {
          console.error(
            chalk.red(`\n  ✖ [INVALID_OPTION] Unknown scanner "${s}". Valid scanners: ${Array.from(validIds).join(', ')}.\n`)
          );
          process.exit(2);
        }
        if (seenScanners.has(s)) {
          console.error(
            chalk.red(`\n  ✖ [INVALID_OPTION] Duplicate scanner "${s}" in --scanner.\n`)
          );
          process.exit(2);
        }
        seenScanners.add(s);
      }
      explicitScanners = rawList as ScannerCategory[];
    } else if (options.all) {
      explicitScanners = ['secrets', 'environment', 'dependencies', 'sast'];
    } else if (
      options.secrets ||
      options.environment ||
      options.dependencies === true ||
      options.sast === true
    ) {
      explicitScanners = [];
      if (options.secrets) explicitScanners.push('secrets');
      if (options.environment) explicitScanners.push('environment');
      if (options.dependencies === true) explicitScanners.push('dependencies');
      if (options.sast === true) explicitScanners.push('sast');
    }

    const disabledScanners: ScannerCategory[] = [];
    if (options.dependencies === false) disabledScanners.push('dependencies');
    if (options.sast === false) disabledScanners.push('sast');

    if (explicitScanners) {
      const disabledSet = new Set(disabledScanners);
      explicitScanners = explicitScanners.filter((s) => !disabledSet.has(s));
    }

    await executeScanAndReport({
      commandName: 'scan',
      projectRoot,
      scanners: explicitScanners,
      disabledScanners,
      configPath: options.config,
      ignoreProjectConfig: Boolean(options.ignoreProjectConfig),
      gitHistory: Boolean(options.gitHistory),
      offline: Boolean(options.offline),
      risk: Boolean(options.risk),
      formatOpt: options.format,
      outputOpt: options.output,
      overwrite: Boolean(options.overwrite),
      noColor: options.color === false,
      verbose: Boolean(options.verbose),
      quiet: Boolean(options.quiet),
      failOnSeverity: rawThreshold,
      failOnIncomplete: Boolean(options.failOnIncomplete),
    });
  });

program
  .command('risk [root]')
  .description('Run security scan with Risk Assessment & Intelligence Engine')
  .option('--format <format>', 'Output format: terminal|json|sarif (default: terminal)', 'terminal')
  .option('-o, --output <path>', 'Write report safely to file path')
  .option('--overwrite', 'Allow overwriting an existing output file')
  .option('--no-color', 'Disable ANSI colors in terminal output')
  .option('--verbose', 'Show detailed findings and remediations')
  .option('--min-priority <priority>', 'Presentation filter: P0|P1|P2|P3|P4', 'P4')
  .option('--offline', 'Run without external vulnerability network lookups')
  .option('--sast', 'Include opt-in SAST scanner')
  .option('--no-dependencies', 'Exclude Dependency Vulnerability scanner')
  .option('--fail-on-incomplete', 'Exit with code 1 if any required scanner is partial, failed, timed out, or unregistered')
  .option('-c, --config <path>', 'Path to .securetrailrc.json config file')
  .option('--ignore-project-config', 'Ignore repository-local .securetrailrc.json and .securetrailignore')
  .action(async (root: string | undefined, options) => {
    // Reject genuinely unknown command names (e.g. `securetrail bogus`) while preserving
    // `securetrail`, `securetrail .`, `securetrail ./dir`, and `securetrail check [root]`.
    if (
      root !== undefined &&
      process.argv[2] !== 'check' &&
      !root.startsWith('.') &&
      !root.includes('/') &&
      !root.includes('\\') &&
      !fs.existsSync(path.resolve(root))
    ) {
      console.error(
        chalk.red(
          `\n  ✖ [UNKNOWN_COMMAND] Unknown command "${root}". Run "securetrail --help" to see available commands.\n`
        )
      );
      process.exit(2);
    }

    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();
    const scanners: ScannerCategory[] = ['secrets', 'environment'];
    if (options.dependencies !== false) scanners.push('dependencies');
    if (options.sast) scanners.push('sast');

    const minPrio = (options.minPriority ?? 'P4') as RemediationPriority;
    if (!['P0', 'P1', 'P2', 'P3', 'P4'].includes(minPrio)) {
      console.error(chalk.red(`\n  ✖ [INVALID_OPTION] Invalid --min-priority "${String(options.minPriority)}". Expected P0..P4.\n`));
      process.exit(2);
    }

    await executeScanAndReport({
      commandName: 'risk',
      projectRoot,
      scanners,
      configPath: options.config,
      ignoreProjectConfig: Boolean(options.ignoreProjectConfig),
      offline: Boolean(options.offline),
      risk: true,
      formatOpt: options.format,
      outputOpt: options.output,
      overwrite: Boolean(options.overwrite),
      noColor: options.color === false,
      verbose: Boolean(options.verbose),
      minPriority: minPrio,
      failOnIncomplete: Boolean(options.failOnIncomplete),
    });
  });

program
  .command('services')
  .description('List available security scanners and intelligence engines')
  .option('--format <format>', 'Output format: terminal|json (default: terminal)', 'terminal')
  .action((options) => {
    const fmt = String(options.format ?? 'terminal').toLowerCase();
    if (fmt !== 'terminal' && fmt !== 'table' && fmt !== 'json') {
      console.error(chalk.red(`\n  ✖ [UNSUPPORTED_FORMAT] Unsupported format "${String(options.format)}". Expected terminal or json.\n`));
      process.exit(2);
    }

    const registry = createDefaultScannerRegistry();
    const inventory = listRegisteredServices(registry);

    if (fmt === 'json') {
      process.stdout.write(JSON.stringify(inventory, null, 2) + '\n');
      return;
    }

    console.log('');
    console.log(chalk.bold.cyan('  SecureTrail Security Services'));
    console.log('');
    console.log(chalk.bold('  Available Security Scanners'));
    for (const s of inventory.scanners) {
      const mode = s.defaultEnabled ? chalk.green('default') : chalk.dim('opt-in');
      console.log(`    ${chalk.bold(s.id.padEnd(14))} ${s.name} (${mode}) — ${s.description}`);
    }
    console.log('');
    console.log(chalk.bold('  Intelligence Engines'));
    for (const e of inventory.intelligenceEngines) {
      console.log(`    ${chalk.bold(e.id.padEnd(14))} ${e.name} (opt-in) — ${e.description}`);
    }
    console.log('');
    console.log(chalk.dim(`  Total scanners: ${inventory.scanners.length}`));
    console.log(chalk.dim(`  Total intelligence engines: ${inventory.intelligenceEngines.length}`));
    console.log('');
  });

const configCmd = program
  .command('config')
  .description('Validate or inspect effective SecureTrail configuration');

configCmd
  .command('validate [root]')
  .description('Validate project SecureTrail configuration without running scanners')
  .option('-c, --config <path>', 'Path to .securetrailrc.json or securetrail.config.json')
  .action((root: string | undefined, options) => {
    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();
    try {
      loadScanConfig(projectRoot, { configPath: options.config });
      console.log('');
      console.log(chalk.bold('  SecureTrail Configuration Validation'));
      console.log(chalk.green.bold('  Status: VALID'));
      console.log(chalk.dim('  Configuration loaded successfully. All supported configuration checks passed.'));
      console.log('');
    } catch (err) {
      console.error('');
      console.error(chalk.bold('  SecureTrail Configuration Validation'));
      console.error(chalk.red.bold('  Status: INVALID'));
      console.error(chalk.red(`  Error: ${sanitizeErrorMessage(err)}`));
      console.error('');
      process.exit(2);
    }
  });

configCmd
  .command('show [root]')
  .description('Display effective merged configuration with sensitive values redacted')
  .option('-c, --config <path>', 'Path to .securetrailrc.json or securetrail.config.json')
  .action((root: string | undefined, options) => {
    if (
      options.framework &&
      !(SUPPORTED_FRAMEWORKS as readonly string[]).includes(options.framework)
    ) {
      console.error(
        chalk.red(
          `Invalid framework "${options.framework}". Supported: ${SUPPORTED_FRAMEWORKS.join(', ')}`
        )
      );
      process.exit(2);
    }

    const projectRoot = root || process.cwd();
    try {
      const effective = loadScanConfig(projectRoot, { configPath: options.config });
      const redacted = redactConfigObject(effective);
      process.stdout.write(JSON.stringify(redacted, null, 2) + '\n');
    } catch (err) {
      console.error(chalk.red(`\n  ✖ Configuration error: ${sanitizeErrorMessage(err)}\n`));
      process.exit(2);
    }
  });

program.parse();
