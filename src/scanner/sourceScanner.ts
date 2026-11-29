// src/scanner/sourceScanner.ts
// AST-based scanning of JS/TS source files to find every env var access pattern.
// Includes constant folding: resolves process.env[variable] when the variable
// is assigned a string literal in the same or outer scope.

import * as fs from 'fs';
import * as path from 'path';
import { parse, ParserPlugin } from '@babel/parser';
import traverse, { NodePath, Scope } from '@babel/traverse';
import * as t from '@babel/types';
import { EnvUsage } from '../types';
import { readFileSafe, walkFilesSafe } from '../utils/filesystem/safeFs';

const SOURCE_EXTENSIONS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];

const DEFAULT_EXCLUDE_DIRS = [
  'node_modules',
  'dist',
  'build',
  '.next',
  '.cache',
  'coverage',
  '__pycache__',
  '.git',
];

function globPatternToRegExp(pattern: string): RegExp {
  const normalized = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
  let regexStr = '^';
  let i = 0;
  while (i < normalized.length) {
    const ch = normalized[i];
    if (ch === '*' && normalized[i + 1] === '*') {
      if (normalized[i + 2] === '/') {
        regexStr += '(?:.*/)?';
        i += 3;
      } else {
        regexStr += '.*';
        i += 2;
      }
    } else if (ch === '*') {
      regexStr += '[^/]*';
      i += 1;
    } else if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
    } else {
      regexStr += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i += 1;
    }
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

/**
 * Scan all source files in a directory and return every env var usage.
 * Uses walkFilesSafe() to enforce path-boundary, symlink, and file-size protections.
 */
export async function scanSourceFiles(
  root: string,
  include?: string[],
  exclude?: string[]
): Promise<EnvUsage[]> {
  const excludeDirs = [
    ...DEFAULT_EXCLUDE_DIRS,
    ...(exclude || []).map((entry) =>
      entry.replace(/\\/g, '/').replace(/^\*\*\//, '').replace(/\/\*\*$/, '')
    ),
  ];

  const hasInclude = Boolean(include && include.length > 0);
  const walkResult = await walkFilesSafe(root, {
    excludeDirs,
    extensions: hasInclude ? undefined : SOURCE_EXTENSIONS,
    followSymlinks: false,
  });

  const includeMatchers = hasInclude ? include!.map(globPatternToRegExp) : null;
  const resolvedRoot = fs.existsSync(root) ? fs.realpathSync(root) : path.resolve(root);
  const allUsages: EnvUsage[] = [];

  for (const file of walkResult.files) {
    if (includeMatchers) {
      const relPosix = path.relative(resolvedRoot, file).replace(/\\/g, '/');
      if (!includeMatchers.some((re) => re.test(relPosix))) {
        continue;
      }
    }

    const readRes = readFileSafe(file, resolvedRoot);
    if (!readRes.ok || readRes.content === undefined) {
      continue;
    }

    try {
      const usages = scanFile(file, readRes.content);
      allUsages.push(...usages);
    } catch {
      // Silently skip files that can't be parsed
    }
  }

  return allUsages;
}

/**
 * Scan a single file using Babel's AST parser.
 *
 * Detects all patterns:
 *   - process.env.KEY                          → static
 *   - process.env['KEY']                       → static
 *   - process.env[variable]                    → try constant fold, else dynamic
 *   - const key = 'KEY'; process.env[key]      → resolved via constant folding ✨
 *   - import.meta.env.KEY                      → static (Vite)
 *   - const { KEY } = process.env              → static (destructuring)
 */
export function scanFile(
  filePath: string,
  preloadedContent?: string,
  preParsedAst?: t.File
): EnvUsage[] {
  let ast: t.File;
  if (preParsedAst) {
    ast = preParsedAst;
  } else {
    const code = preloadedContent ?? fs.readFileSync(filePath, 'utf-8');
    const ext = path.extname(filePath).toLowerCase();
    const plugins = getBabelPlugins(ext);

    try {
      ast = parse(code, { sourceType: 'module', plugins, errorRecovery: true });
    } catch {
      try {
        ast = parse(code, { sourceType: 'script', plugins, errorRecovery: true });
      } catch {
        return [];
      }
    }
  }

  // ── Pass 1: Build constant string map & local env-wrapper names ────────────
  const constantStrings = buildConstantStringMap(ast);
  const envWrapperNames = collectEnvWrapperNames(ast);

  // ── Pass 2: Traverse AST and collect env usages ────────────────────────────
  const usages: EnvUsage[] = [];

  traverse(ast, {
    MemberExpression(nodePath) {
      const node = nodePath.node;

      // Pattern 1: process.env.KEY or process.env['KEY'] or process.env[var]
      if (isProcessEnvAccess(node)) {
        const usage = extractProcessEnvUsage(node, filePath, nodePath, constantStrings);
        if (usage) usages.push(usage);
        return;
      }

      // Pattern 2: import.meta.env.KEY (Vite)
      if (isImportMetaEnvAccess(node)) {
        const usage = extractImportMetaEnvUsage(node, filePath, nodePath, constantStrings);
        if (usage) usages.push(usage);
        return;
      }
    },

    // Pattern 3: const { KEY } = process.env (destructuring)
    VariableDeclarator(nodePath) {
      const node = nodePath.node;
      if (
        t.isObjectPattern(node.id) &&
        t.isMemberExpression(node.init) &&
        isProcessEnvObject(node.init)
      ) {
        for (const prop of node.id.properties) {
          if (t.isObjectProperty(prop) && t.isIdentifier(prop.key)) {
            usages.push({
              key: prop.key.name,
              file: filePath,
              line: prop.loc?.start.line ?? 0,
              column: prop.loc?.start.column ?? 0,
              isDynamic: false,
              accessPattern: `const { ${prop.key.name} } = process.env`,
            });
          }
        }
      }
    },

    // Pattern 4: requireEnv("KEY"), getEnv("KEY"), readEnv("KEY"), env("KEY"), env.get("KEY"), etc.
    CallExpression(nodePath) {
      const usage = extractWrapperCallUsage(
        nodePath.node,
        filePath,
        nodePath,
        constantStrings,
        envWrapperNames
      );
      if (usage) usages.push(usage);
    },
  });

  return deduplicateUsages(usages);
}

// ─── Constant folding ─────────────────────────────────────────────────────────

/**
 * Build a map of { variableName → "string literal value" } for the entire file.
 * Covers:
 *   const key = "OPENROUTER_API_KEY"
 *   var name = 'HF_API_KEY'
 *   let k = `PORT`  (template literal with no expressions)
 */
function buildConstantStringMap(ast: t.File): Map<string, string> {
  const constants = new Map<string, string>();

  traverse(ast, {
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (!t.isIdentifier(id) || !init) return;

      // const key = "STRING"
      if (t.isStringLiteral(init)) {
        constants.set(id.name, init.value);
        return;
      }

      // const key = `STRING` (no-expression template literal)
      if (t.isTemplateLiteral(init) && init.expressions.length === 0) {
        constants.set(id.name, init.quasis[0].value.cooked ?? '');
        return;
      }
    },
  });

  return constants;
}

/**
 * Try to resolve a dynamic identifier to a constant string.
 * Checks (in order):
 *   1. File-level constant map (built above)
 *   2. Babel scope binding — walks up the scope chain looking for
 *      a string literal initializer
 */
function resolveIdentifierToString(
  name: string,
  nodePath: NodePath,
  constantStrings: Map<string, string>
): string | null {
  // Check file-level constants first (fast path)
  if (constantStrings.has(name)) {
    return constantStrings.get(name)!;
  }

  // Walk Babel's scope chain
  try {
    const binding = nodePath.scope.getBinding(name);
    if (!binding) return null;

    const bindingPath = binding.path;

    // const/let/var x = "VALUE"
    if (
      t.isVariableDeclarator(bindingPath.node) &&
      t.isStringLiteral((bindingPath.node as t.VariableDeclarator).init)
    ) {
      return ((bindingPath.node as t.VariableDeclarator).init as t.StringLiteral).value;
    }

    // Template literal with no expressions: const x = `VALUE`
    if (
      t.isVariableDeclarator(bindingPath.node) &&
      t.isTemplateLiteral((bindingPath.node as t.VariableDeclarator).init)
    ) {
      const tpl = (bindingPath.node as t.VariableDeclarator).init as t.TemplateLiteral;
      if (tpl.expressions.length === 0) {
        return tpl.quasis[0].value.cooked ?? null;
      }
    }
  } catch {
    // scope walking can fail on malformed ASTs — safe to ignore
  }

  return null;
}

const KNOWN_ENV_WRAPPER_NAMES = new Set([
  'requireEnv',
  'getEnv',
  'readEnv',
  'getEnvVar',
  'requireEnvVar',
  'getRequiredEnv',
  'mustGetEnv',
  'getEnvironmentVariable',
  'readEnvVar',
]);

const KNOWN_ENV_METHOD_NAMES = new Set(['get', 'require', 'read', 'getEnv', 'requireEnv', 'readEnv']);
const KNOWN_ENV_OBJECT_NAMES = new Set(['env', 'processEnv', 'envVars']);
const ENV_KEY_SHAPE_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Collect local wrapper function names that take a parameter `p` and read `process.env[p]`
 * or `import.meta.env[p]`, plus simple aliases of known env wrappers.
 */
function collectEnvWrapperNames(ast: t.File): Set<string> {
  const wrappers = new Set<string>(KNOWN_ENV_WRAPPER_NAMES);

  function bodyReadsEnvParam(fnNode: t.Function, paramName: string): boolean {
    let found = false;
    traverse(
      t.file(t.program([t.isBlockStatement(fnNode.body) ? fnNode.body : t.returnStatement(fnNode.body)])),
      {
        MemberExpression(innerPath) {
          const m = innerPath.node;
          if (
            (isProcessEnvAccess(m) || isImportMetaEnvAccess(m)) &&
            m.computed &&
            t.isIdentifier(m.property, { name: paramName })
          ) {
            found = true;
            innerPath.stop();
          }
        },
      }
    );
    return found;
  }

  traverse(ast, {
    FunctionDeclaration(nodePath) {
      const fn = nodePath.node;
      if (!fn.id || fn.params.length === 0) return;
      const firstParam = fn.params[0];
      if (t.isIdentifier(firstParam) && bodyReadsEnvParam(fn, firstParam.name)) {
        wrappers.add(fn.id.name);
      }
    },
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (!t.isIdentifier(id) || !init) return;
      if ((t.isArrowFunctionExpression(init) || t.isFunctionExpression(init)) && init.params.length > 0) {
        const firstParam = init.params[0];
        if (t.isIdentifier(firstParam) && bodyReadsEnvParam(init, firstParam.name)) {
          wrappers.add(id.name);
        }
      } else if (t.isIdentifier(init) && wrappers.has(init.name)) {
        wrappers.add(id.name);
      }
    },
  });

  return wrappers;
}

function getWrapperCallLabel(
  callee: t.Expression | t.V8IntrinsicIdentifier,
  wrappers: Set<string>
): string | null {
  if (t.isIdentifier(callee) && wrappers.has(callee.name)) {
    return callee.name;
  }
  if (
    t.isMemberExpression(callee) &&
    !callee.computed &&
    t.isIdentifier(callee.property) &&
    KNOWN_ENV_METHOD_NAMES.has(callee.property.name) &&
    t.isIdentifier(callee.object) &&
    KNOWN_ENV_OBJECT_NAMES.has(callee.object.name)
  ) {
    return `${callee.object.name}.${callee.property.name}`;
  }
  return null;
}

function extractWrapperCallUsage(
  node: t.CallExpression,
  filePath: string,
  nodePath: NodePath,
  constantStrings: Map<string, string>,
  wrappers: Set<string>
): EnvUsage | null {
  const label = getWrapperCallLabel(node.callee, wrappers);
  if (!label || node.arguments.length === 0) return null;

  const arg = node.arguments[0];
  const line = node.loc?.start.line ?? 0;
  const column = node.loc?.start.column ?? 0;

  if (t.isStringLiteral(arg) && arg.value.trim()) {
    if (!ENV_KEY_SHAPE_RE.test(arg.value.trim())) {
      return null;
    }
    return {
      key: arg.value,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `${label}("${arg.value}")`,
    };
  }

  if (t.isTemplateLiteral(arg) && arg.expressions.length === 0) {
    const val = arg.quasis[0]?.value.cooked ?? '';
    if (val.trim()) {
      if (!ENV_KEY_SHAPE_RE.test(val.trim())) {
        return null;
      }
      return {
        key: val,
        file: filePath,
        line,
        column,
        isDynamic: false,
        accessPattern: `${label}(\`${val}\`)`,
      };
    }
  }

  if (t.isIdentifier(arg)) {
    // Ignore the internal `process.env[name]` parameter inside the wrapper definition itself
    const binding = nodePath.scope.getBinding(arg.name);
    if (binding && binding.kind === 'param') {
      return null;
    }
    const resolved = resolveIdentifierToString(arg.name, nodePath, constantStrings);
    if (resolved) {
      return {
        key: resolved,
        file: filePath,
        line,
        column,
        isDynamic: false,
        accessPattern: `${label}(${arg.name}) → "${resolved}" (resolved)`,
      };
    }
    return {
      key: '__dynamic__',
      file: filePath,
      line,
      column,
      isDynamic: true,
      accessPattern: `${label}(${arg.name}) (unresolvable)`,
    };
  }

  return {
    key: '__dynamic__',
    file: filePath,
    line,
    column,
    isDynamic: true,
    accessPattern: `${label}(<expression>)`,
  };
}

// ─── Pattern matchers ─────────────────────────────────────────────────────────

function isProcessEnvAccess(node: t.MemberExpression): boolean {
  return (
    t.isMemberExpression(node.object) &&
    t.isIdentifier((node.object as t.MemberExpression).object, { name: 'process' }) &&
    t.isIdentifier((node.object as t.MemberExpression).property, { name: 'env' })
  );
}

function isProcessEnvObject(node: t.MemberExpression): boolean {
  return (
    t.isIdentifier(node.object, { name: 'process' }) &&
    t.isIdentifier(node.property, { name: 'env' })
  );
}

function isImportMetaEnvAccess(node: t.MemberExpression): boolean {
  return (
    t.isMemberExpression(node.object) &&
    t.isMetaProperty((node.object as t.MemberExpression).object as t.Node) &&
    t.isIdentifier((node.object as t.MemberExpression).property, { name: 'env' })
  );
}

function extractProcessEnvUsage(
  node: t.MemberExpression,
  filePath: string,
  nodePath: NodePath,
  constantStrings: Map<string, string>
): EnvUsage | null {
  const line = node.loc?.start.line ?? 0;
  const column = node.loc?.start.column ?? 0;

  // process.env.KEY — direct dot access
  if (t.isIdentifier(node.property) && !node.computed) {
    return {
      key: node.property.name,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `process.env.${node.property.name}`,
    };
  }

  // process.env['KEY'] — bracket string literal
  if (node.computed && t.isStringLiteral(node.property)) {
    return {
      key: node.property.value,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `process.env['${node.property.value}']`,
    };
  }

  // process.env[variable] — try to resolve via constant folding ✨
  if (node.computed && t.isIdentifier(node.property)) {
    const binding = nodePath.scope.getBinding(node.property.name);
    if (binding && binding.kind === 'param') {
      const fnParent = nodePath.getFunctionParent();
      const fnName =
        fnParent && t.isFunctionDeclaration(fnParent.node) && fnParent.node.id
          ? fnParent.node.id.name
          : fnParent &&
              (t.isArrowFunctionExpression(fnParent.node) || t.isFunctionExpression(fnParent.node)) &&
              t.isVariableDeclarator(fnParent.parent) &&
              t.isIdentifier(fnParent.parent.id)
            ? fnParent.parent.id.name
            : undefined;
      if (fnName && KNOWN_ENV_WRAPPER_NAMES.has(fnName)) {
        return null;
      }
    }

    const resolved = resolveIdentifierToString(
      node.property.name,
      nodePath,
      constantStrings
    );

    if (resolved) {
      // Successfully resolved! Treat as static.
      return {
        key: resolved,
        file: filePath,
        line,
        column,
        isDynamic: false,
        accessPattern: `process.env[${node.property.name}] → "${resolved}" (resolved)`,
      };
    }

    // Could not resolve — genuinely dynamic
    return {
      key: '__dynamic__',
      file: filePath,
      line,
      column,
      isDynamic: true,
      accessPattern: `process.env[${node.property.name}] (unresolvable)`,
    };
  }

  // process.env[expression] — complex expression, truly dynamic
  if (node.computed) {
    return {
      key: '__dynamic__',
      file: filePath,
      line,
      column,
      isDynamic: true,
      accessPattern: `process.env[<expression>]`,
    };
  }

  return null;
}

function extractImportMetaEnvUsage(
  node: t.MemberExpression,
  filePath: string,
  nodePath: NodePath,
  constantStrings: Map<string, string>
): EnvUsage | null {
  const line = node.loc?.start.line ?? 0;
  const column = node.loc?.start.column ?? 0;

  // import.meta.env.KEY
  if (t.isIdentifier(node.property) && !node.computed) {
    return {
      key: node.property.name,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `import.meta.env.${node.property.name}`,
    };
  }

  // import.meta.env['KEY']
  if (node.computed && t.isStringLiteral(node.property)) {
    return {
      key: node.property.value,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `import.meta.env['${node.property.value}']`,
    };
  }

  // import.meta.env[variable] — try constant folding
  if (node.computed && t.isIdentifier(node.property)) {
    const resolved = resolveIdentifierToString(
      node.property.name,
      nodePath,
      constantStrings
    );
    if (resolved) {
      return {
        key: resolved,
        file: filePath,
        line,
        column,
        isDynamic: false,
        accessPattern: `import.meta.env[${node.property.name}] → "${resolved}" (resolved)`,
      };
    }
    return {
      key: '__dynamic__',
      file: filePath,
      line,
      column,
      isDynamic: true,
      accessPattern: `import.meta.env[${node.property.name}] (unresolvable)`,
    };
  }

  return null;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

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

function deduplicateUsages(usages: EnvUsage[]): EnvUsage[] {
  const seen = new Set<string>();
  return usages.filter((u) => {
    const sig = `${u.key}:${u.file}:${u.line}`;
    if (seen.has(sig)) return false;
    seen.add(sig);
    return true;
  });
}
