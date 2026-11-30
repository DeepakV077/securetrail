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
import { readFileSafe, resolveCanonicalPath, walkFilesSafe } from '../utils/filesystem/safeFs';
import { compilePathGlob } from '../utils/globMatcher';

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

function sourceGlob(pattern: string): (value: string) => boolean {
  const normalized = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
  return compilePathGlob(normalized, { question: true, optionalDirectory: true, allowEmptyDirectory: true });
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

  const includeMatchers = hasInclude ? include!.map(sourceGlob) : null;
  const resolvedRoot = fs.existsSync(root) ? fs.realpathSync(root) : path.resolve(root);
  const allUsages: EnvUsage[] = [];

  for (const file of walkResult.files) {
    if (includeMatchers) {
      const relPosix = path.relative(resolvedRoot, file).replace(/\\/g, '/');
      if (!includeMatchers.some((matches) => matches(relPosix))) {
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
    const readPath = preloadedContent === undefined ? resolveCanonicalPath(filePath) : undefined;
    const code = readPath ? readFileSafe(readPath, path.dirname(readPath)).content : preloadedContent;
    if (code === undefined) return [];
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
  const enumMap = collectTsStringEnums(ast);
  const envAliasBindings = collectEnvObjectAliases(ast);

  // ── Pass 2: Traverse AST and collect env usages ────────────────────────────
  const usages: EnvUsage[] = [];

  traverse(ast, {
    MemberExpression(nodePath) {
      const node = nodePath.node;

      // Pattern 1: process.env.KEY / process.env['KEY'] / process.env[EXPR] / alias.KEY
      const aliasKind = getEnvAliasKind(node.object, nodePath, envAliasBindings);
      if (isProcessEnvAccess(node) || aliasKind === 'process.env') {
        const extracted = extractEnvMemberUsages(
          node,
          filePath,
          nodePath,
          constantStrings,
          enumMap,
          aliasKind === 'process.env' ? 'process.env(alias)' : 'process.env'
        );
        usages.push(...extracted);
        return;
      }

      // Pattern 2: import.meta.env.KEY / import.meta.env[EXPR] / alias.KEY
      if (isImportMetaEnvAccess(node) || aliasKind === 'import.meta.env') {
        const extracted = extractEnvMemberUsages(
          node,
          filePath,
          nodePath,
          constantStrings,
          enumMap,
          aliasKind === 'import.meta.env' ? 'import.meta.env(alias)' : 'import.meta.env'
        );
        usages.push(...extracted);
        return;
      }
    },

    // Pattern 3: const { KEY, ['KEY2']: x } = process.env | import.meta.env | alias
    VariableDeclarator(nodePath) {
      const node = nodePath.node;
      if (!t.isObjectPattern(node.id) || !node.init) return;
      const isDirectEnv =
        t.isMemberExpression(node.init) &&
        (isProcessEnvObject(node.init) || isImportMetaEnvObject(node.init));
      const aliasKind = getEnvAliasKind(node.init, nodePath, envAliasBindings);
      if (!isDirectEnv && !aliasKind) return;

      const sourceLabel =
        aliasKind ??
        (t.isMemberExpression(node.init) && isImportMetaEnvObject(node.init)
          ? 'import.meta.env'
          : 'process.env');

      for (const prop of node.id.properties) {
        if (t.isObjectProperty(prop)) {
          let keyName: string | null = null;
          if (!prop.computed && t.isIdentifier(prop.key)) {
            keyName = prop.key.name;
          } else if (t.isStringLiteral(prop.key)) {
            keyName = prop.key.value;
          } else if (prop.computed) {
            const evalRes = evaluateStaticStringExpr(prop.key, nodePath, constantStrings, enumMap);
            for (const k of evalRes.values) {
              usages.push({
                key: k,
                file: filePath,
                line: prop.loc?.start.line ?? 0,
                column: prop.loc?.start.column ?? 0,
                isDynamic: false,
                accessPattern: `const { [${k}] } = ${sourceLabel}`,
              });
            }
            continue;
          }
          if (keyName) {
            usages.push({
              key: keyName,
              file: filePath,
              line: prop.loc?.start.line ?? 0,
              column: prop.loc?.start.column ?? 0,
              isDynamic: false,
              accessPattern: `const { ${keyName} } = ${sourceLabel}`,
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
  // Walk Babel's scope chain first to respect lexical shadowing & mutability
  try {
    const binding = nodePath.scope.getBinding(name);
    if (binding) {
      if (!binding.constant) return null;
      const bindingNode = binding.path.node;
      if (t.isVariableDeclarator(bindingNode) && bindingNode.init) {
        let init: t.Node = bindingNode.init;
        while (
          t.isTSAsExpression(init) ||
          t.isTSTypeAssertion(init) ||
          t.isTSSatisfiesExpression(init) ||
          t.isParenthesizedExpression(init)
        ) {
          init = init.expression;
        }
        if (t.isStringLiteral(init)) return init.value;
        if (t.isTemplateLiteral(init) && init.expressions.length === 0) {
          return init.quasis[0].value.cooked ?? null;
        }
      }
      return null;
    }
  } catch {
    // scope walking can fail on malformed ASTs — fall through safely
  }

  return constantStrings.get(name) ?? null;
}

type EnvAliasKind = 'process.env' | 'import.meta.env';

function isImportMetaEnvObject(node: t.MemberExpression): boolean {
  return t.isMetaProperty(node.object) && t.isIdentifier(node.property, { name: 'env' });
}

function collectTsStringEnums(ast: t.File): Map<string, Map<string, string>> {
  const enums = new Map<string, Map<string, string>>();
  traverse(ast, {
    TSEnumDeclaration(nodePath) {
      const members = new Map<string, string>();
      for (const m of nodePath.node.members) {
        const key = t.isIdentifier(m.id)
          ? m.id.name
          : t.isStringLiteral(m.id)
            ? m.id.value
            : null;
        if (key && m.initializer && t.isStringLiteral(m.initializer)) {
          members.set(key, m.initializer.value);
        }
      }
      if (members.size > 0) {
        enums.set(nodePath.node.id.name, members);
      }
    },
  });
  return enums;
}

function collectEnvObjectAliases(ast: t.File): Map<t.Node, EnvAliasKind> {
  const aliases = new Map<t.Node, EnvAliasKind>();
  traverse(ast, {
    VariableDeclarator(nodePath) {
      const { id, init } = nodePath.node;
      if (!t.isIdentifier(id) || !init) return;
      const binding = nodePath.scope.getBinding(id.name);
      if (!binding || !binding.constant) return;
      if (t.isMemberExpression(init)) {
        if (isProcessEnvObject(init)) {
          aliases.set(binding.identifier, 'process.env');
        } else if (isImportMetaEnvObject(init)) {
          aliases.set(binding.identifier, 'import.meta.env');
        }
      }
    },
  });
  return aliases;
}

function getEnvAliasKind(
  node: t.Node,
  nodePath: NodePath,
  aliases: Map<t.Node, EnvAliasKind>
): EnvAliasKind | null {
  if (!t.isIdentifier(node)) return null;
  const binding = nodePath.scope.getBinding(node.name);
  if (!binding) return null;
  return aliases.get(binding.identifier) ?? null;
}

interface StaticEvalResult {
  values: string[];
  prefix?: string;
}

function evaluateStaticStringExpr(
  expr: t.Node,
  nodePath: NodePath,
  constantStrings: Map<string, string>,
  enumMap: Map<string, Map<string, string>>,
  depth = 0
): StaticEvalResult {
  if (depth > 8) return { values: [] };

  let curr = expr;
  while (
    t.isTSAsExpression(curr) ||
    t.isTSTypeAssertion(curr) ||
    t.isTSSatisfiesExpression(curr) ||
    t.isParenthesizedExpression(curr)
  ) {
    curr = curr.expression;
  }

  if (t.isStringLiteral(curr)) {
    return { values: [curr.value] };
  }

  if (t.isTemplateLiteral(curr)) {
    if (curr.expressions.length === 0) {
      return { values: [curr.quasis[0].value.cooked ?? ''] };
    }
    let combinations = [curr.quasis[0].value.cooked ?? ''];
    let prefix: string | undefined = combinations[0] || undefined;
    for (let i = 0; i < curr.expressions.length; i++) {
      const sub = evaluateStaticStringExpr(curr.expressions[i], nodePath, constantStrings, enumMap, depth + 1);
      const tail = curr.quasis[i + 1].value.cooked ?? '';
      if (sub.values.length === 0) {
        if (i === 0 && combinations[0]) {
          prefix = combinations[0];
        } else if (i === 0 && sub.prefix) {
          prefix = combinations[0] + sub.prefix;
        }
        return { values: [], ...(prefix ? { prefix } : {}) };
      }
      const next: string[] = [];
      for (const base of combinations) {
        for (const val of sub.values) {
          if (next.length < 16) next.push(`${base}${val}${tail}`);
        }
      }
      combinations = next;
    }
    return { values: combinations };
  }

  if (t.isIdentifier(curr)) {
    const resolved = resolveIdentifierToString(curr.name, nodePath, constantStrings);
    if (resolved !== null) return { values: [resolved] };
    // Check if binding points to a static expression initializer
    const binding = nodePath.scope.getBinding(curr.name);
    if (binding && binding.constant && t.isVariableDeclarator(binding.path.node) && binding.path.node.init) {
      return evaluateStaticStringExpr(binding.path.node.init, binding.path, constantStrings, enumMap, depth + 1);
    }
    return { values: [] };
  }

  if (t.isBinaryExpression(curr) && curr.operator === '+') {
    const left = evaluateStaticStringExpr(curr.left, nodePath, constantStrings, enumMap, depth + 1);
    const right = evaluateStaticStringExpr(curr.right, nodePath, constantStrings, enumMap, depth + 1);
    if (left.values.length > 0 && right.values.length > 0) {
      const combined: string[] = [];
      for (const l of left.values) {
        for (const r of right.values) {
          if (combined.length < 16) combined.push(`${l}${r}`);
        }
      }
      return { values: combined };
    }
    if (left.values.length === 1 && left.values[0]) {
      return { values: [], prefix: left.values[0] };
    }
    return { values: [] };
  }

  if (t.isMemberExpression(curr) && !curr.computed && t.isIdentifier(curr.object) && t.isIdentifier(curr.property)) {
    // TS String Enum lookup
    const enumMembers = enumMap.get(curr.object.name);
    if (enumMembers?.has(curr.property.name)) {
      return { values: [enumMembers.get(curr.property.name)!] };
    }
    // Constant object literal lookup: const KEYS = { DB: 'DATABASE_URL' } as const;
    const binding = nodePath.scope.getBinding(curr.object.name);
    if (binding && binding.constant && t.isVariableDeclarator(binding.path.node) && binding.path.node.init) {
      let objNode: t.Node = binding.path.node.init;
      while (t.isTSAsExpression(objNode) || t.isTSTypeAssertion(objNode) || t.isTSSatisfiesExpression(objNode)) {
        objNode = objNode.expression;
      }
      if (t.isObjectExpression(objNode)) {
        for (const prop of objNode.properties) {
          if (
            t.isObjectProperty(prop) &&
            ((t.isIdentifier(prop.key) && prop.key.name === curr.property.name) ||
              (t.isStringLiteral(prop.key) && prop.key.value === curr.property.name))
          ) {
            return evaluateStaticStringExpr(prop.value, binding.path, constantStrings, enumMap, depth + 1);
          }
        }
      }
    }
  }

  if (t.isConditionalExpression(curr)) {
    const c = evaluateStaticStringExpr(curr.consequent, nodePath, constantStrings, enumMap, depth + 1);
    const a = evaluateStaticStringExpr(curr.alternate, nodePath, constantStrings, enumMap, depth + 1);
    if (c.values.length > 0 && a.values.length > 0) {
      return { values: [...new Set([...c.values, ...a.values])] };
    }
    return { values: [] };
  }

  if (t.isLogicalExpression(curr) && (curr.operator === '||' || curr.operator === '??')) {
    const l = evaluateStaticStringExpr(curr.left, nodePath, constantStrings, enumMap, depth + 1);
    const r = evaluateStaticStringExpr(curr.right, nodePath, constantStrings, enumMap, depth + 1);
    if (l.values.length > 0 && r.values.length > 0) {
      return { values: [...new Set([...l.values, ...r.values])] };
    }
    return { values: [] };
  }

  return { values: [] };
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

function extractEnvMemberUsages(
  node: t.MemberExpression,
  filePath: string,
  nodePath: NodePath,
  constantStrings: Map<string, string>,
  enumMap: Map<string, Map<string, string>>,
  prefixLabel: string
): EnvUsage[] {
  const line = node.loc?.start.line ?? 0;
  const column = node.loc?.start.column ?? 0;

  // direct dot access: env.KEY
  if (t.isIdentifier(node.property) && !node.computed) {
    return [{
      key: node.property.name,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `${prefixLabel}.${node.property.name}`,
    }];
  }

  if (!node.computed) return [];

  // Skip wrapper function parameter `p` in `process.env[p]` inside known wrapper definitions
  if (t.isIdentifier(node.property)) {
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
        return [];
      }
    }
  }

  const evalRes = evaluateStaticStringExpr(
    node.property,
    nodePath,
    constantStrings,
    enumMap
  );
  if (evalRes.values.length > 0) {
    return evalRes.values.map((resolved) => ({
      key: resolved,
      file: filePath,
      line,
      column,
      isDynamic: false,
      accessPattern: `${prefixLabel}['${resolved}'] (resolved)`,
    }));
  }

  const exprLabel = t.isIdentifier(node.property) ? node.property.name : '<expression>';
  return [{
    key: '__dynamic__',
    file: filePath,
    line,
    column,
    isDynamic: true,
    accessPattern: `${prefixLabel}[${exprLabel}] (unresolvable)`,
    ...(evalRes.prefix ? { dynamicPrefix: evalRes.prefix } : {}),
  }];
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
