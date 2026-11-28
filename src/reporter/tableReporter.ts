// src/reporter/tableReporter.ts
// Full terminal output with all v1.1 sections.

import chalk from 'chalk';
import { table, getBorderCharacters } from 'table';
import * as path from 'path';
import { AnalysisResult } from '../types';
import { redactSecret } from '../utils/redaction/redactor';

export function printTableReport(result: AnalysisResult, quiet: boolean = false): void {
  const { framework, projectRoot, healthy, dead, missing, dynamic,
    warnings, empty, duplicates, exampleMismatches, securityIssues } = result;

  console.log('');
  console.log(chalk.bold.cyan('  ⚡ securetrail') + chalk.dim(' — environment variable analysis'));
  console.log(chalk.dim(`  Framework: ${chalk.white(framework)} | Root: ${chalk.white(path.relative(process.cwd(), projectRoot) || '.')}`));
  console.log('');

  // ── Security issues first (most critical) ───────────────────────────────────
  if (securityIssues.length > 0) {
    for (const issue of securityIssues) {
      const icon = issue.severity === 'critical' ? chalk.red.bold('🚨 SECURITY') : chalk.yellow('🛡️  Security');
      console.log(`  ${icon}: ${issue.message}`);
      if (issue.file) {
        console.log(chalk.dim(`    at ${path.relative(projectRoot, issue.file)}${issue.line ? ':' + issue.line : ''}`));
      }
      console.log('');
    }
  }

  // ── Summary bar ────────────────────────────────────────────────────────────
  const summary = [
    chalk.green(`✅ ${healthy.length} healthy`),
    chalk.red(`🗑️  ${dead.length} dead`),
    chalk.yellow(`⚠️  ${missing.length} missing`),
    chalk.magenta(`🚨 ${empty.length} empty`),
    chalk.blue(`🔁 ${duplicates.length} duplicate`),
    chalk.dim(`❓ ${dynamic.length} dynamic`),
  ].join(chalk.dim('  │  '));
  console.log(`  ${summary}`);
  console.log('');

  const totalIssues = dead.length + missing.length + empty.length + duplicates.length +
    warnings.filter(w => w.severity === 'error').length + securityIssues.filter(s => s.severity === 'critical').length;

  if (totalIssues === 0 && warnings.length === 0 && exampleMismatches.length === 0) {
    console.log(chalk.green.bold('  ✓ All good! No issues found.\n'));
    return;
  }

  // ── Missing variables ⚠️ ───────────────────────────────────────────────────
  if (missing.length > 0) {
    console.log(chalk.yellow.bold(`  ⚠️  Missing Variables (${missing.length})`));
    console.log(chalk.dim('  Used in source code but NOT declared in .env — will be undefined at runtime'));
    console.log('');
    const rows = missing.map((u) => [
      chalk.yellow.bold(u.key),
      chalk.dim(u.accessPattern),
      chalk.dim(rel(projectRoot, u.file)),
      chalk.dim(String(u.line)),
    ]);
    printTable(
      [['Key', 'Access Pattern', 'File', 'Line'], ...rows]
    );
  }

  // ── Dead variables 🗑️ ──────────────────────────────────────────────────────
  if (dead.length > 0) {
    console.log(chalk.red.bold(`  🗑️  Dead Variables (${dead.length})`));
    console.log(chalk.dim('  Declared in .env but never referenced in source code'));
    console.log('');
    const rows = dead.map((v) => [
      chalk.red(v.key),
      chalk.dim(v.value ? maskValue(v.value) : '(no value)'),
      chalk.dim(rel(projectRoot, v.file)),
      chalk.dim(String(v.line ?? '?')),
    ]);
    printTable([['Key', 'Value', 'File', 'Line'], ...rows]);
  }

  // ── Empty variables 🚨 ─────────────────────────────────────────────────────
  if (empty.length > 0) {
    console.log(chalk.magenta.bold(`  🚨 Empty Variables (${empty.length})`));
    console.log(chalk.dim('  Declared but have no value — may cause runtime errors'));
    console.log('');
    const rows = empty.map((v) => [
      chalk.magenta(v.key),
      chalk.dim(rel(projectRoot, v.file)),
      chalk.dim(String(v.line ?? '?')),
    ]);
    printTable([['Key', 'File', 'Line'], ...rows]);
  }

  // ── Duplicates 🔁 ──────────────────────────────────────────────────────────
  if (duplicates.length > 0) {
    console.log(chalk.blue.bold(`  🔁 Duplicate Variables (${duplicates.length})`));
    console.log(chalk.dim('  Declared more than once — last value wins, which may be unintentional'));
    console.log('');
    for (const dup of duplicates) {
      console.log(`  ${chalk.blue.bold(dup.key)} — declared ${dup.occurrences.length}x:`);
      for (const occ of dup.occurrences) {
        console.log(chalk.dim(`    line ${occ.line}: ${occ.value ? maskValue(occ.value) : '(empty)'}`));
      }
      console.log('');
    }
  }

  // ── .env vs .env.example mismatches 📄 ────────────────────────────────────
  if (exampleMismatches.length > 0) {
    console.log(chalk.cyan.bold(`  📄 .env.example Mismatches (${exampleMismatches.length})`));
    console.log('');

    const inEnvOnly = exampleMismatches.filter((m) => m.presentIn === 'env');
    const inExampleOnly = exampleMismatches.filter((m) => m.presentIn === 'example');

    if (inEnvOnly.length > 0) {
      console.log(chalk.dim('  In .env but missing from .env.example (teammates won\'t know about these):'));
      for (const m of inEnvOnly) {
        console.log(`    ${chalk.cyan(m.key)} ${chalk.dim(`(line ${m.line})`)}`);
      }
      console.log('');
    }
    if (inExampleOnly.length > 0) {
      console.log(chalk.dim('  In .env.example but missing from .env (required var not set locally):'));
      for (const m of inExampleOnly) {
        console.log(`    ${chalk.yellow(m.key)} ${chalk.dim(`(line ${m.line})`)}`);
      }
      console.log('');
    }
  }

  // ── Framework warnings 🔧 ──────────────────────────────────────────────────
  if (warnings.length > 0) {
    console.log(chalk.magenta.bold(`  🔧 Framework Warnings (${warnings.length})`));
    console.log('');
    for (const w of warnings) {
      const icon = w.severity === 'error' ? chalk.red('✖') : w.severity === 'warning' ? chalk.yellow('⚠') : chalk.blue('ℹ');
      console.log(`  ${icon} ${chalk.bold(w.key)}`);
      console.log(`    ${w.message}`);
      if (w.file && w.line) console.log(chalk.dim(`    at ${rel(projectRoot, w.file)}:${w.line}`));
      console.log('');
    }
  }

  // ── Dynamic access ❓ ──────────────────────────────────────────────────────
  if (dynamic.length > 0 && !quiet) {
    console.log(chalk.dim(`  ❓ ${dynamic.length} dynamic env access(es) — cannot be statically resolved:`));
    for (const d of dynamic.slice(0, 3)) {
      console.log(chalk.dim(`    ${rel(projectRoot, d.file)}:${d.line} — ${d.accessPattern}`));
    }
    if (dynamic.length > 3) console.log(chalk.dim(`    ... and ${dynamic.length - 3} more`));
    console.log('');
  }

  // ── Healthy ✅ ─────────────────────────────────────────────────────────────
  if (healthy.length > 0 && !quiet) {
    console.log(chalk.green(`  ✅ ${healthy.length} variable(s) healthy`));
    for (const v of healthy) console.log(chalk.dim(`    ${v.key}`));
    console.log('');
  }

  // ── Exit summary ───────────────────────────────────────────────────────────
  const hasErrors = missing.length > 0 || dead.length > 0 || empty.length > 0 ||
    duplicates.length > 0 || securityIssues.some(s => s.severity === 'critical') ||
    warnings.some(w => w.severity === 'error');

  if (hasErrors) {
    console.log(chalk.red.bold('  ✖ Issues found. See above for details.\n'));
  } else {
    console.log(chalk.green.bold('  ✓ No critical issues found.\n'));
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function getTerminalWidth(): number {
  const cols = process.stdout?.columns;
  if (typeof cols === 'number' && Number.isFinite(cols) && cols > 20) {
    return cols;
  }
  return 100;
}

/**
 * Truncate a file path from the left while preserving the filename.
 */
export function truncatePathLeft(filePath: string, maxWidth: number): string {
  const match = filePath.match(/^((?:\x1b\[[0-9;]*m)*)([\s\S]*?)((?:\x1b\[[0-9;]*m)*)$/);
  const prefix = match?.[1] ?? '';
  const inner = (match?.[2] ?? filePath).replace(/\x1b\[[0-9;]*m/g, '');
  const suffix = match?.[3] ?? '';

  const chars = Array.from(inner.replace(/\\/g, '/'));
  if (maxWidth <= 3 || chars.length <= maxWidth) {
    return filePath;
  }

  const tail = chars.slice(-(maxWidth - 3)).join('');
  const slashIdx = tail.indexOf('/');
  const shortened =
    slashIdx > 0 && slashIdx < tail.length - 4 ? '...' + tail.slice(slashIdx) : '...' + tail;
  return `${prefix}${shortened}${suffix}`;
}

function computeColumnWidths(colCount: number, termWidth: number): Record<number, { width: number; wrapWord: boolean }> {
  // Account for 2-space indent + table borders/padding (~3 chars per column + 1)
  const overhead = 2 + colCount * 3 + 1;
  const usable = Math.max(24, termWidth - overhead);

  if (colCount === 4) {
    // [Key, Access Pattern / Value, File, Line]
    const lineW = Math.max(4, Math.min(6, Math.floor(usable * 0.1)));
    const keyW = Math.max(8, Math.min(26, Math.floor(usable * 0.25)));
    const fileW = Math.max(10, Math.min(36, Math.floor(usable * 0.35)));
    const midW = Math.max(8, usable - lineW - keyW - fileW);
    return {
      0: { width: keyW, wrapWord: true },
      1: { width: midW, wrapWord: true },
      2: { width: fileW, wrapWord: true },
      3: { width: lineW, wrapWord: false },
    };
  }

  if (colCount === 3) {
    // [Key, File, Line]
    const lineW = Math.max(4, Math.min(6, Math.floor(usable * 0.12)));
    const keyW = Math.max(10, Math.min(30, Math.floor(usable * 0.35)));
    const fileW = Math.max(10, usable - lineW - keyW);
    return {
      0: { width: keyW, wrapWord: true },
      1: { width: fileW, wrapWord: true },
      2: { width: lineW, wrapWord: false },
    };
  }

  const evenW = Math.max(8, Math.floor(usable / colCount));
  const cols: Record<number, { width: number; wrapWord: boolean }> = {};
  for (let i = 0; i < colCount; i++) cols[i] = { width: evenW, wrapWord: true };
  return cols;
}

function printTable(rows: string[][]): void {
  const [header, ...body] = rows;
  const colCount = header.length;
  const termWidth = getTerminalWidth();
  const columns = computeColumnWidths(colCount, termWidth);

  const fileColIdx = colCount === 4 ? 2 : colCount === 3 ? 1 : -1;
  const maxFileW = fileColIdx >= 0 ? columns[fileColIdx].width : 40;

  const styledBody = body.map((row) =>
    row.map((cell, idx) => (idx === fileColIdx ? truncatePathLeft(cell, maxFileW) : cell))
  );

  const styledRows = [
    header.map((h) => chalk.bold(h)),
    ...styledBody,
  ];
  const out = table(styledRows, {
    border: getBorderCharacters('norc'),
    columnDefault: { paddingLeft: 1, paddingRight: 1 },
    columns,
    drawHorizontalLine: (i, total) => i === 0 || i === 1 || i === total,
  });
  console.log(out.replace(/^/gm, '  '));
}

function rel(root: string, filePath: string): string {
  return path.relative(root, filePath) || filePath;
}

/**
 * Redact variable values completely without disclosing prefix or suffix characters.
 */
export function maskValue(value: string): string {
  return redactSecret(value);
}
