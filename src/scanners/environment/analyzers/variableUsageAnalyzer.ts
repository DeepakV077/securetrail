// src/scanners/environment/analyzers/variableUsageAnalyzer.ts
// Reuses Babel AST sourceScanner and adds AST fallback detection (ENV-023),
// missing-from-example (ENV-019), unused-example (ENV-020), and missing-required (ENV-022).

import { parse, ParserPlugin } from '@babel/parser';
import traverse from '@babel/traverse';
import * as t from '@babel/types';
import * as path from 'path';
import { ScannerDiagnostic } from '../../../core/engine/scanContext';
import { RawFinding } from '../../../core/findings/finding';
import { scanFile } from '../../../scanner/sourceScanner';
import { EnvUsage } from '../../../types';
import { readFileSafe } from '../../../utils/filesystem/safeFs';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo, SourceFallbackUsage } from '../types';
import { isSensitiveVarName, isWeakOrPlaceholderFallback } from '../utils/valueClassifier';

const CODE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
const OS_GLOBALS = new Set([
  'NODE_ENV', 'PATH', 'HOME', 'USER', 'SHELL', 'PWD', 'TMPDIR', 'TZ', 'LANG', 'LC_ALL',
]);
const VITE_BUILTINS = new Set(['MODE', 'BASE_URL', 'PROD', 'DEV', 'SSR']);

function getBabelPlugins(ext: string): ParserPlugin[] {
  const base: ParserPlugin[] = [
    'decorators-legacy',
    'classProperties',
    'optionalChaining',
    'nullishCoalescingOperator',
    'importMeta',
    'dynamicImport',
    'exportDefaultFrom',
    'exportNamespaceFrom',
  ];
  if (ext === '.ts' || ext === '.tsx') base.push('typescript');
  else base.push('flow');
  if (ext === '.jsx' || ext === '.tsx') base.push('jsx');
  return base;
}

function isEnvMemberExpr(node: t.Node | null | undefined): string | null {
  if (!t.isMemberExpression(node) || node.computed) return null;
  if (!t.isIdentifier(node.property)) return null;

  if (
    t.isMemberExpression(node.object) &&
    t.isIdentifier(node.object.object, { name: 'process' }) &&
    t.isIdentifier(node.object.property, { name: 'env' })
  ) {
    return node.property.name;
  }

  if (
    t.isMemberExpression(node.object) &&
    t.isMetaProperty(node.object.object) &&
    t.isIdentifier(node.object.property, { name: 'env' })
  ) {
    return node.property.name;
  }

  return null;
}

/**
 * Use Babel AST to detect hardcoded string fallbacks like:
 *   process.env.JWT_SECRET || 'dev-secret'
 *   process.env.API_KEY ?? 'changeme'
 *   const { SECRET = 'hardcoded' } = process.env
 */
export function detectFallbackUsages(code: string, filePath: string): SourceFallbackUsage[] {
  const ext = path.extname(filePath).toLowerCase();
  const plugins = getBabelPlugins(ext);

  let ast: t.File;
  try {
    ast = parse(code, { sourceType: 'module', plugins, errorRecovery: true });
  } catch {
    return [];
  }

  const fallbacks: SourceFallbackUsage[] = [];

  traverse(ast, {
    LogicalExpression(nodePath) {
      const { operator, left, right } = nodePath.node;
      if (operator !== '||' && operator !== '??') return;

      const envKey = isEnvMemberExpr(left);
      if (!envKey) return;

      if (t.isStringLiteral(right) && right.value.length > 0) {
        fallbacks.push({
          key: envKey,
          fallbackValue: right.value,
          file: filePath,
          line: nodePath.node.loc?.start.line ?? 1,
          column: nodePath.node.loc?.start.column ?? 0,
          accessPattern: `process.env.${envKey} ${operator} <literal>`,
        });
      }
    },

    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (
        !t.isObjectPattern(id) ||
        !t.isMemberExpression(init) ||
        !t.isIdentifier(init.object, { name: 'process' }) ||
        !t.isIdentifier(init.property, { name: 'env' })
      ) {
        return;
      }

      for (const prop of id.properties) {
        if (
          t.isObjectProperty(prop) &&
          t.isIdentifier(prop.key) &&
          t.isAssignmentPattern(prop.value) &&
          t.isStringLiteral(prop.value.right) &&
          prop.value.right.value.length > 0
        ) {
          fallbacks.push({
            key: prop.key.name,
            fallbackValue: prop.value.right.value,
            file: filePath,
            line: prop.loc?.start.line ?? 1,
            column: prop.loc?.start.column ?? 0,
            accessPattern: `const { ${prop.key.name} = <literal> } = process.env`,
          });
        }
      }
    },
  });

  return fallbacks;
}

export function analyzeVariableUsage(
  projectRoot: string,
  candidateFiles: readonly string[],
  envFiles: readonly EnvFileInfo[],
  framework: string,
  maxFileSizeBytes: number,
  sensitiveVarNames: readonly string[] = [],
  allowedPublicVars: readonly string[] = []
): {
  findings: RawFinding[];
  usages: EnvUsage[];
  diagnostics: ScannerDiagnostic[];
  partial: boolean;
} {
  const findings: RawFinding[] = [];
  const usages: EnvUsage[] = [];
  const fallbacks: SourceFallbackUsage[] = [];
  const diagnostics: ScannerDiagnostic[] = [];
  let partial = false;

  for (const filePath of candidateFiles) {
    const ext = path.extname(filePath).toLowerCase();
    if (!CODE_EXTENSIONS.has(ext)) continue;

    const readRes = readFileSafe(filePath, projectRoot, maxFileSizeBytes);
    if (!readRes.ok || readRes.content === undefined) {
      if (readRes.diagnostic) {
        diagnostics.push({
          level:
            readRes.diagnostic.code === 'PERMISSION_DENIED' ||
            readRes.diagnostic.code === 'READ_ERROR'
              ? 'error'
              : 'warning',
          message: readRes.diagnostic.message,
          file: readRes.diagnostic.file,
          code: readRes.diagnostic.code,
        });
        if (
          readRes.diagnostic.code === 'PERMISSION_DENIED' ||
          readRes.diagnostic.code === 'READ_ERROR'
        ) {
          partial = true;
        }
      }
      continue;
    }

    try {
      usages.push(...scanFile(filePath));
      fallbacks.push(...detectFallbackUsages(readRes.content, filePath));
    } catch {
      // Malformed files shouldn't crash the scan
    }
  }

  // ENV-023: Unsafe hardcoded fallbacks in source code for sensitive variables
  const env023 = ENVIRONMENT_RULE_MAP.get('ENV-023')!;
  for (const fb of fallbacks) {
    const isSensitive = isSensitiveVarName(fb.key, sensitiveVarNames, allowedPublicVars);
    const isWeak = isWeakOrPlaceholderFallback(fb.fallbackValue);
    if (isSensitive || isWeak) {
      findings.push({
        ruleId: env023.id,
        scanner: 'environment',
        title: 'Unsafe hardcoded fallback for environment variable',
        description: `${fb.accessPattern} provides a hardcoded fallback value for "${fb.key}".`,
        severity: isSensitive ? 'high' : 'medium',
        confidence: isSensitive ? 'high' : 'medium',
        location: { file: fb.file, startLine: fb.line, startColumn: fb.column },
        evidence: fb.accessPattern,
        remediation: env023.remediation,
        fingerprintDiscriminator: `fallback:${fb.key}:${fb.line}`,
      });
    }
  }

  const nonExampleFiles = envFiles.filter((f) => f.kind !== 'example');
  const exampleFiles = envFiles.filter((f) => f.kind === 'example');

  const declaredKeys = new Set<string>();
  const emptyKeys = new Set<string>();
  for (const ef of nonExampleFiles) {
    for (const e of ef.entries) {
      declaredKeys.add(e.key);
      if (e.value === undefined || e.value === '') emptyKeys.add(e.key);
    }
  }

  const exampleKeys = new Set<string>();
  for (const ef of exampleFiles) {
    for (const e of ef.entries) exampleKeys.add(e.key);
  }

  const usedStaticKeys = new Set<string>();
  const firstUsageByKey = new Map<string, EnvUsage>();
  for (const u of usages) {
    if (u.isDynamic) continue;
    if (OS_GLOBALS.has(u.key)) continue;
    if (framework === 'vite' && VITE_BUILTINS.has(u.key)) continue;
    usedStaticKeys.add(u.key);
    if (!firstUsageByKey.has(u.key)) firstUsageByKey.set(u.key, u);
  }

  // ENV-022: Used in source code, missing from all non-example env files (only if at least one env file or example exists, or always flag missing)
  const env022 = ENVIRONMENT_RULE_MAP.get('ENV-022')!;
  if (nonExampleFiles.length > 0) {
    for (const [key, usage] of firstUsageByKey.entries()) {
      if (!declaredKeys.has(key)) {
        findings.push({
          ruleId: env022.id,
          scanner: 'environment',
          title: 'Missing environment variable',
          description: `"${key}" is accessed via ${usage.accessPattern} but is not declared in any .env file.`,
          severity: env022.defaultSeverity,
          confidence: 'high',
          location: { file: usage.file, startLine: usage.line || 1, startColumn: usage.column },
          evidence: usage.accessPattern,
          remediation: env022.remediation,
          fingerprintDiscriminator: `missing:${key}`,
        });
      }
    }
  }

  // ENV-019: Used in source (or declared in .env) but missing from .env.example
  if (exampleFiles.length > 0) {
    const env019 = ENVIRONMENT_RULE_MAP.get('ENV-019')!;
    for (const [key, usage] of firstUsageByKey.entries()) {
      if (!exampleKeys.has(key)) {
        findings.push({
          ruleId: env019.id,
          scanner: 'environment',
          title: 'Environment variable missing from .env.example',
          description: `"${key}" is used in source code but not documented in ${exampleFiles[0].relPath}.`,
          severity: env019.defaultSeverity,
          confidence: 'high',
          location: { file: usage.file, startLine: usage.line || 1, startColumn: usage.column },
          evidence: usage.accessPattern,
          remediation: env019.remediation,
          fingerprintDiscriminator: `missing-example:${key}`,
        });
      }
    }

    // ENV-020: Declared in .env.example but unused in source (informational)
    const env020 = ENVIRONMENT_RULE_MAP.get('ENV-020')!;
    for (const ef of exampleFiles) {
      for (const e of ef.entries) {
        if (!usedStaticKeys.has(e.key)) {
          findings.push({
            ruleId: env020.id,
            scanner: 'environment',
            title: 'Unused variable in .env.example',
            description: `"${e.key}" is declared in ${ef.relPath} but never referenced in scanned source code.`,
            severity: env020.defaultSeverity,
            confidence: 'medium',
            location: { file: ef.filePath, startLine: e.line },
            evidence: `${e.key}=`,
            remediation: env020.remediation,
            fingerprintDiscriminator: `unused-example:${e.key}`,
          });
        }
      }
    }
  }

  return { findings, usages, diagnostics, partial };
}
