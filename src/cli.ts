#!/usr/bin/env node
// src/cli.ts

import { Command } from 'commander';
import chalk from 'chalk';
import { analyze } from './analyzer';
import { findWorkspaceRoots } from './frameworks/detector';
import { printTableReport } from './reporter/tableReporter';
import { printJsonReport } from './reporter/jsonReporter';
import { printSarifReport } from './reporter/sarifReporter';
import { Framework } from './types';
import {
  createDefaultScannerRegistry,
  listRegisteredServices,
  loadScanConfig,
  redactConfigObject,
  ScanEngine,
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

const program = new Command();

program
  .name('securetrail')
  .description('Static analysis for environment variables — dead, missing, empty, duplicate, and security checks')
  .version('1.2.0');

program
  .command('check [root]', { isDefault: true })
  .description('Analyze environment variables in a project')
  .option('-e, --env-file <path>', 'Path to .env file (default: auto-detected)')
  .option('-x, --env-example <path>', 'Path to .env.example file')
  .option('-f, --framework <name>', 'Framework: nextjs|vite|react|express|nestjs|remix|nuxt|astro|node')
  .option('-o, --output <format>', 'Output format: table|json|sarif (default: table)')
  .option('--fail-on <items>', 'Comma-separated: dead,missing,empty,duplicates,security,warnings', 'missing')
  .option('--include <globs>', 'Comma-separated glob patterns to include')
  .option('--exclude <dirs>', 'Comma-separated dirs to exclude')
  .option('--monorepo', 'Scan all workspace packages')
  .option('-q, --quiet', 'Suppress healthy variable list')
  .action(async (root: string | undefined, options) => {
    const projectRoot = root || process.cwd();
    const outputFormat = (options.output ?? 'table') as 'table' | 'json' | 'sarif';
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
          printSarifReport(result);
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
      console.error(chalk.dim(`  ${(err as Error).message}\n`));
      process.exit(2);
    }
  });

program
  .command('list [root]')
  .description('List all env vars found in .env and source code')
  .option('-e, --env-file <path>', 'Path to .env file')
  .option('-f, --framework <name>', 'Framework override')
  .action(async (root: string | undefined, options) => {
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
  .option('--format <format>', 'Report format: terminal|json|sarif (default: terminal)')
  .option('-o, --output <pathOrFormat>', 'Output file path (or legacy format: terminal|json|sarif)')
  .option('--overwrite', 'Allow overwriting an existing output file')
  .option('--no-color', 'Disable ANSI colors in terminal output')
  .option('--verbose', 'Show detailed findings and remediations in terminal output')
  .option('--fail-on <severity>', 'Fail threshold: critical|high|medium|low|info', 'high')
  .option('--fail-on-incomplete', 'Exit with code 1 if any required scanner is partial, failed, timed out, or unregistered')
  .option('-q, --quiet', 'Suppress informational diagnostics')
  .action(async (root: string | undefined, options) => {
    const projectRoot = root || process.cwd();
    const registry = createDefaultScannerRegistry();

    let scanners: ScannerCategory[] = [];
    if (options.scanner) {
      scanners = (options.scanner as string)
        .split(',')
        .map((s) => s.trim() as ScannerCategory)
        .filter(Boolean);
    } else if (options.all) {
      scanners.push('secrets', 'environment', 'dependencies', 'sast');
    } else {
      if (options.secrets) scanners.push('secrets');
      if (options.environment) scanners.push('environment');
      if (options.dependencies === true) scanners.push('dependencies');
      if (options.sast === true) scanners.push('sast');
      if (scanners.length === 0) {
        scanners.push('secrets', 'environment');
        if (options.dependencies !== false) {
          scanners.push('dependencies');
        }
      }
    }

    if (options.dependencies === false) {
      scanners = scanners.filter((s) => s !== 'dependencies');
    }
    if (options.sast === false) {
      scanners = scanners.filter((s) => s !== 'sast');
    }

    try {
      const { format, outputFile } = resolveFormatAndOutput(options.format, options.output);

      const engine = new ScanEngine(registry);
      const report = await engine.run({
        root: projectRoot,
        scanners,
        configPath: options.config,
        gitHistory: Boolean(options.gitHistory),
        offline: Boolean(options.offline),
        risk: Boolean(options.risk),
      });

      const reportingEngine = new ReportingEngine();
      const rendered = reportingEngine.generateFromScanReport(report, {
        format,
        noColor: options.color === false,
        verbose: Boolean(options.verbose),
      });

      if (outputFile) {
        await writeReportSafely(rendered, outputFile, {
          baseDir: process.cwd(),
          overwrite: Boolean(options.overwrite),
        });
        if (format === 'terminal' && !options.quiet) {
          console.error(`Report written to ${outputFile}`);
        }
      } else {
        process.stdout.write(rendered + '\n');
      }

      const threshold = (options.failOn ?? 'high') as Severity;
      const thresholdScore = SEVERITY_ORDER[threshold] ?? SEVERITY_ORDER.high;
      const hasBlockingFinding = report.findings.some(
        (f) => !f.suppression?.suppressed && SEVERITY_ORDER[f.severity] >= thresholdScore
      );

      const hasIncompleteCoverage =
        Boolean(options.failOnIncomplete) &&
        (report.overallStatus !== 'success' ||
          report.scanners.some(
            (r) =>
              r.status !== 'success' &&
              (r.status !== 'skipped' ||
                r.diagnostics.some((d) => d.code === 'SCANNER_NOT_REGISTERED'))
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
      if (err instanceof ReportingError || err instanceof OutputWriteError) {
        console.error(chalk.red(`\n  ✖ [${err.code}] ${err.message}\n`));
        process.exit(2);
      }
      console.error(chalk.red('\n  ✖ Error running securetrail scan:'));
      console.error(chalk.dim(`  ${(err as Error).message}\n`));
      process.exit(2);
    }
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
  .action(async (root: string | undefined, options) => {
    const projectRoot = root || process.cwd();
    const registry = createDefaultScannerRegistry();

    const scanners: ScannerCategory[] = ['secrets', 'environment'];
    if (options.dependencies !== false) scanners.push('dependencies');
    if (options.sast) scanners.push('sast');

    const minPrio = (options.minPriority ?? 'P4') as RemediationPriority;
    if (!['P0', 'P1', 'P2', 'P3', 'P4'].includes(minPrio)) {
      console.error(chalk.red(`\n  ✖ Invalid --min-priority "${String(options.minPriority)}". Expected P0..P4.\n`));
      process.exit(2);
    }

    try {
      const { format, outputFile } = resolveFormatAndOutput(options.format, options.output);

      const report = await new ScanEngine(registry).run({
        root: projectRoot,
        scanners,
        configPath: options.config,
        offline: Boolean(options.offline),
        risk: true,
      });

      const normalized = normalizeScanReport(report);
      const rendered = new ReportingEngine().generate(normalized, {
        format,
        noColor: options.color === false,
        verbose: Boolean(options.verbose),
        minPriority: minPrio,
      });

      if (outputFile) {
        await writeReportSafely(rendered, outputFile, {
          baseDir: process.cwd(),
          overwrite: Boolean(options.overwrite),
        });
      } else {
        process.stdout.write(rendered + '\n');
      }

      const hasIncompleteCoverage =
        Boolean(options.failOnIncomplete) &&
        (report.overallStatus !== 'success' ||
          report.scanners.some(
            (r) =>
              r.status !== 'success' &&
              (r.status !== 'skipped' ||
                r.diagnostics.some((d) => d.code === 'SCANNER_NOT_REGISTERED'))
          ));

      if (report.hasFailures || report.riskAssessment?.status === 'failed' || hasIncompleteCoverage) {
        process.exit(1);
      }
    } catch (err) {
      if (err instanceof ReportingError || err instanceof OutputWriteError) {
        console.error(chalk.red(`\n  ✖ [${err.code}] ${err.message}\n`));
        process.exit(2);
      }
      console.error(chalk.red('\n  ✖ Error running securetrail risk:'));
      console.error(chalk.dim(`  ${(err as Error).message}\n`));
      process.exit(2);
    }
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
