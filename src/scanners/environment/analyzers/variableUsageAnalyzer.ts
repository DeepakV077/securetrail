// src/scanners/environment/analyzers/variableUsageAnalyzer.ts
// Reuses Babel AST sourceScanner and adds AST fallback detection (ENV-023),
// missing-from-example (ENV-019), unused-example (ENV-020), and missing-required (ENV-022).

import { parse, ParserPlugin } from '@babel/parser';
import traverse from '@babel/traverse';
import * as t from '@babel/types';
import * as path from 'path';
import type { AcquireSource } from '../../../core/engine/sourceAcquisition';
import { FileOutcome } from '../../../core/engine/fileCoverage';
import { ScanSharedCache, ScannerDiagnostic } from '../../../core/engine/scanContext';
import { RawFinding } from '../../../core/findings/finding';
import { scanFile } from '../../../scanner/sourceScanner';
import { EnvUsage } from '../../../types';
import { readFileSafe } from '../../../utils/filesystem/safeFs';
import { parseSastFile } from '../../sast/parser/astParser';
import { ENVIRONMENT_RULE_MAP } from '../rules/environmentRules';
import { EnvFileInfo, SourceFallbackUsage } from '../types';
import { isSensitiveVarName, isWeakOrPlaceholderFallback } from '../utils/valueClassifier';

const CODE_EXTENSIONS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
const OS_GLOBALS = new Set([
  'NODE_ENV', 'PATH', 'HOME', 'USER', 'SHELL', 'PWD', 'TMPDIR', 'TZ', 'LANG', 'LC_ALL',
]);
const VITE_BUILTINS = new Set(['MODE', 'BASE_URL', 'PROD', 'DEV', 'SSR']);

const BASE_BABEL_PLUGINS: readonly ParserPlugin[] = [
  'decorators-legacy',
  'classProperties',
  'optionalChaining',
  'nullishCoalescingOperator',
  'importMeta',
  'dynamicImport',
  'exportDefaultFrom',
  'exportNamespaceFrom',
];

const BABEL_PLUGIN_CACHE: Record<string, ParserPlugin[]> = {
  '.ts': [...BASE_BABEL_PLUGINS, 'typescript'],
  '.tsx': [...BASE_BABEL_PLUGINS, 'typescript', 'jsx'],
  '.jsx': [...BASE_BABEL_PLUGINS, 'flow', 'jsx'],
  '.js': [...BASE_BABEL_PLUGINS, 'flow'],
  '.mjs': [...BASE_BABEL_PLUGINS, 'flow'],
  '.cjs': [...BASE_BABEL_PLUGINS, 'flow'],
};

function getBabelPlugins(ext: string): ParserPlugin[] {
  return BABEL_PLUGIN_CACHE[ext] ?? BABEL_PLUGIN_CACHE['.js'];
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

export function detectFallbackUsagesFromAst(ast: t.File, filePath: string): SourceFallbackUsage[] {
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

  return detectFallbackUsagesFromAst(ast, filePath);
}

function yieldToEventLoop(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

export async function analyzeVariableUsage(
  projectRoot: string,
  candidateFiles: readonly string[],
  envFiles: readonly EnvFileInfo[],
  framework: string,
  maxFileSizeBytes: number,
  sensitiveVarNames: readonly string[] = [],
  allowedPublicVars: readonly string[] = [],
  cancellation: {
    abortSignal?: AbortSignal;
    deadlineAt?: number;
    sharedCache?: ScanSharedCache;
    acquireSource?: AcquireSource;
    recordOutcome?: (file: string, outcome: FileOutcome, reason?: string) => void;
  } = {}
): Promise<{
  findings: RawFinding[];
  usages: EnvUsage[];
  diagnostics: ScannerDiagnostic[];
  partial: boolean;
}> {
  const findings: RawFinding[] = [];
  const usages: EnvUsage[] = [];
  const fallbacks: SourceFallbackUsage[] = [];
  const diagnostics: ScannerDiagnostic[] = [];
  let partial = false;
  let processedSinceYield = 0;

  for (const filePath of candidateFiles) {
    if (
      cancellation.abortSignal?.aborted ||
      (cancellation.deadlineAt !== undefined && Date.now() >= cancellation.deadlineAt)
    ) {
      partial = true;
      break;
    }

    const ext = path.extname(filePath).toLowerCase();
    if (!CODE_EXTENSIONS.has(ext)) continue;

    const readRes = cancellation.acquireSource
      ? await cancellation.acquireSource(filePath, projectRoot, maxFileSizeBytes,
        cancellation.abortSignal, cancellation.deadlineAt)
      : readFileSafe(
      filePath,
      projectRoot,
      maxFileSizeBytes,
      cancellation.sharedCache?.pathCache
    );
    if (!readRes) {
      partial = true;
      break;
    }
    if (!readRes.ok || readRes.content === undefined) {
      cancellation.recordOutcome?.(filePath, 'failed', readRes.diagnostic?.code ?? 'READ_ERROR');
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

    // Conservative lexical prefilter: every supported env-access pattern contains "env"
    let parseComplete = true;
    let recoveredErrors = false;
    if (readRes.content.includes('env')) {
      try {
        let ast: t.File | null = null;
        if (cancellation.sharedCache) {
          const parsed = parseSastFile(
            filePath,
            filePath,
            readRes.content,
            {}
          );
          if (parsed?.ast) {
            ast = parsed.ast;
            recoveredErrors = parsed.hasMaterialParseErrors;
          }
        }
        if (!ast) {
          const plugins = getBabelPlugins(ext);
          try {
            ast = parse(readRes.content, { sourceType: 'module', plugins, errorRecovery: true });
          } catch {
            try {
              ast = parse(readRes.content, { sourceType: 'script', plugins, errorRecovery: true });
            } catch {
              ast = null;
            }
          }
          recoveredErrors = Boolean((ast as (t.File & { errors?: unknown[] }) | null)?.errors?.length);
        }
        if (ast) {
          usages.push(...scanFile(filePath, readRes.content, ast));
          fallbacks.push(...detectFallbackUsagesFromAst(ast, filePath));
        } else {
          parseComplete = false;
        }
      } catch {
        parseComplete = false;
      }
    }
    if (parseComplete && !recoveredErrors) {
      cancellation.recordOutcome?.(filePath, 'analyzed');
    } else {
      partial = true;
      const code = parseComplete ? 'ENV_SOURCE_ANALYSIS_PARTIAL' : 'ENV_SOURCE_ANALYSIS_FAILED';
      cancellation.recordOutcome?.(filePath, parseComplete ? 'partial' : 'failed', code);
      diagnostics.push({
        level: 'warning', code, file: path.relative(projectRoot, filePath),
        message: 'Environment variable usage analysis could not complete for this source file.',
      });
    }

    processedSinceYield++;
    if (processedSinceYield % 10 === 0) {
      await yieldToEventLoop();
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
  const allReferencedKeys = new Set<string>();
  const firstUsageByKey = new Map<string, EnvUsage>();
  const dynamicUsages: EnvUsage[] = [];

  for (const u of usages) {
    if (u.isDynamic) {
      dynamicUsages.push(u);
      continue;
    }
    allReferencedKeys.add(u.key);
    if (OS_GLOBALS.has(u.key)) continue;
    if (framework === 'vite' && VITE_BUILTINS.has(u.key)) continue;
    usedStaticKeys.add(u.key);
    if (!firstUsageByKey.has(u.key)) firstUsageByKey.set(u.key, u);
  }

  for (const dyn of dynamicUsages) {
    diagnostics.push({
      level: 'info',
      code: 'ENV_DYNAMIC_ACCESS',
      file: dyn.file,
      message: `Unresolved dynamic environment access at line ${dyn.line || 1}: ${dyn.accessPattern}`,
    });
  }

  const hasUnconstrainedDynamic = dynamicUsages.some((d) => !d.dynamicPrefix);
  const dynamicPrefixes = dynamicUsages
    .map((d) => d.dynamicPrefix)
    .filter((p): p is string => Boolean(p));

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
    // Suppress when unconstrained dynamic env access makes unused-variable detection uncertain.
    if (hasUnconstrainedDynamic) {
      diagnostics.push({
        level: 'info',
        code: 'ENV_UNUSED_UNCERTAIN',
        message: 'Skipped unused .env.example variable checks because dynamic environment access makes usage uncertain.',
      });
    } else {
      const env020 = ENVIRONMENT_RULE_MAP.get('ENV-020')!;
      for (const ef of exampleFiles) {
        for (const e of ef.entries) {
          const matchedByPrefix = dynamicPrefixes.some((p) => e.key.startsWith(p));
          if (!allReferencedKeys.has(e.key) && !matchedByPrefix) {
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
  }

  return { findings, usages, diagnostics, partial };
}
