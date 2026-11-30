// src/frameworks/detector.ts
// Auto-detects JS/TS framework from package.json and config files.

import * as fs from 'fs';
import * as path from 'path';
import { Framework } from '../types';
import { assertCurrentContainment, readFileSafe, resolveCanonicalPath, resolveWithinRoot } from '../utils/filesystem/safeFs';

export function detectFramework(root: string): Framework {
  const { content } = readFileSafe('package.json', root);
  if (content === undefined) return 'unknown';

  let pkg: Record<string, unknown>;
  try {
    const parsed = JSON.parse(content) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return 'unknown';
    }
    pkg = parsed as Record<string, unknown>;
  } catch {
    return 'unknown';
  }

  const rawDeps = pkg.dependencies && typeof pkg.dependencies === 'object' && !Array.isArray(pkg.dependencies)
    ? (pkg.dependencies as Record<string, unknown>)
    : {};
  const rawDevDeps = pkg.devDependencies && typeof pkg.devDependencies === 'object' && !Array.isArray(pkg.devDependencies)
    ? (pkg.devDependencies as Record<string, unknown>)
    : {};
  const d = Array.from(new Set([...Object.keys(rawDeps), ...Object.keys(rawDevDeps)]));

  // Order matters — check most specific first
  if (d.includes('next'))                                          return 'nextjs';
  if (d.includes('@sveltejs/kit'))                                 return 'sveltekit';
  if (d.includes('@angular/core'))                                 return 'angular';
  if (d.includes('@remix-run/react') || d.includes('@remix-run/node')) return 'remix';
  if (d.includes('nuxt') || d.includes('nuxt3'))                  return 'nuxt';
  if (d.includes('astro'))                                         return 'astro';
  if (d.includes('@nestjs/core'))                                  return 'nestjs';

  // Vite: check dep or config file
  if (d.includes('vite') ||
      fs.existsSync(path.join(root, 'vite.config.ts')) ||
      fs.existsSync(path.join(root, 'vite.config.js')))           return 'vite';

  // Express / Fastify / Koa (distinct framework identities)
  if (d.includes('express'))                                       return 'express';
  if (d.includes('fastify'))                                       return 'fastify';
  if (d.includes('koa'))                                           return 'koa';

  // Vue (when not Nuxt or Vite-first)
  if (d.includes('vue'))                                           return 'vue';

  // React (CRA or other bundler)
  if (d.includes('react'))                                         return 'react';

  // Plain Node
  if (pkg.engines || d.includes('nodemon') || d.includes('ts-node')) return 'node';

  return 'unknown';
}

/**
 * Scan a monorepo for multiple package roots.
 * Looks for workspaces defined in root package.json
 * and returns each sub-package that has its own .env file.
 */
export function findWorkspaceRoots(root: string): string[] {
  const { content } = readFileSafe('package.json', root);
  if (content === undefined) return [root];

  let pkg: Record<string, unknown>;
  try {
    const parsed = JSON.parse(content) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return [root];
    }
    pkg = parsed as Record<string, unknown>;
  } catch {
    return [root];
  }

  const workspaces: string[] = [];
  const canonicalRoot = resolveCanonicalPath(root);

  // npm/yarn workspaces: { "workspaces": ["packages/*", "apps/*"] }
  const ws = pkg.workspaces;
  const patterns: unknown[] = Array.isArray(ws)
    ? ws
    : Array.isArray((ws as Record<string, unknown>)?.packages)
      ? ((ws as Record<string, string[]>).packages)
      : [];

  for (const pattern of patterns) {
    if (typeof pattern !== 'string') continue;
    // Expand simple glob patterns like "packages/*"
    const base = pattern.replace(/\/\*$/, '');
    try {
      const baseDir = resolveWithinRoot(canonicalRoot, base);
      assertCurrentContainment(canonicalRoot, baseDir);
      const before = fs.lstatSync(baseDir);
      const entries = fs.readdirSync(baseDir, { withFileTypes: true });
      assertCurrentContainment(canonicalRoot, baseDir);
      const after = fs.lstatSync(baseDir);
      if (before.dev !== after.dev || before.ino !== after.ino || !after.isDirectory()) continue;
      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const sub = resolveWithinRoot(canonicalRoot, path.join(baseDir, entry.name));
        workspaces.push(sub);
      }
    } catch {
      // Ignore missing, unreadable and out-of-root workspace paths.
    }
  }

  return workspaces.length > 0 ? workspaces : [root];
}
