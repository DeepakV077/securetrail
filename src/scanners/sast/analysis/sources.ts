// src/scanners/sast/analysis/sources.ts
// Identifies untrusted taint sources in JS/TS/JSX/TSX ASTs.

import * as t from '@babel/types';
import { TaintInfo, TaintLabel } from '../types';

const HTTP_REQ_NAMES = new Set(['req', 'request', 'ctx']);
const HTTP_REQ_PROPS = new Set(['query', 'params', 'body', 'headers', 'cookies', 'url', 'originalUrl']);
const DOM_LOCATION_PROPS = new Set(['search', 'hash', 'href', 'pathname']);

function memberChain(node: t.Node): string[] | null {
  if (t.isIdentifier(node)) return [node.name];
  if (t.isMemberExpression(node) && !node.computed && t.isIdentifier(node.property)) {
    const base = memberChain(node.object);
    return base ? [...base, node.property.name] : null;
  }
  return null;
}

/**
 * Determine if an AST expression directly represents an untrusted taint source.
 */
export function identifyTaintSource(node: t.Node): TaintInfo | null {
  const line = node.loc?.start.line ?? 1;

  // MemberExpression chains: req.query.x, window.location.search, document.URL, event.data
  if (t.isMemberExpression(node)) {
    const chain = memberChain(node);
    if (chain && chain.length >= 2) {
      const [root, second] = chain;

      // Express / Node / Fastify / Koa: req.query, req.params, req.body, req.headers, req.cookies
      if (HTTP_REQ_NAMES.has(root) && HTTP_REQ_PROPS.has(second)) {
        return {
          tainted: true,
          labels: ['http-input'],
          sourceName: chain.join('.'),
          sourceLine: line,
          propagationPath: [`source:${chain.join('.')}`],
        };
      }

      // ctx.request.body / ctx.query
      if (root === 'ctx' && second === 'request' && chain[2] && HTTP_REQ_PROPS.has(chain[2])) {
        return {
          tainted: true,
          labels: ['http-input'],
          sourceName: chain.join('.'),
          sourceLine: line,
          propagationPath: [`source:${chain.join('.')}`],
        };
      }

      // DOM sources: window.location.*, document.location.*, document.URL, document.referrer
      if ((root === 'window' || root === 'document') && second === 'location') {
        if (chain.length === 2 || DOM_LOCATION_PROPS.has(chain[2])) {
          return {
            tainted: true,
            labels: ['dom-input'],
            sourceName: chain.join('.'),
            sourceLine: line,
            propagationPath: [`source:${chain.join('.')}`],
          };
        }
      }

      if (root === 'document' && (second === 'URL' || second === 'referrer' || second === 'cookie')) {
        return {
          tainted: true,
          labels: ['dom-input'],
          sourceName: chain.join('.'),
          sourceLine: line,
          propagationPath: [`source:${chain.join('.')}`],
        };
      }

      if ((root === 'event' || root === 'e') && second === 'data') {
        return {
          tainted: true,
          labels: ['dom-input'],
          sourceName: chain.join('.'),
          sourceLine: line,
          propagationPath: [`source:${chain.join('.')}`],
        };
      }
    }
  }

  // CallExpression sources: req.json(), searchParams.get(...), new URLSearchParams(...)
  if (t.isCallExpression(node)) {
    const chain = memberChain(node.callee);
    if (chain) {
      const joined = chain.join('.');
      if (
        (HTTP_REQ_NAMES.has(chain[0]) && chain[1] === 'json') ||
        joined.endsWith('searchParams.get') ||
        joined === 'URLSearchParams.get'
      ) {
        const label: TaintLabel = joined.includes('searchParams') ? 'dom-input' : 'http-input';
        return {
          tainted: true,
          labels: [label],
          sourceName: `${joined}()`,
          sourceLine: line,
          propagationPath: [`source:${joined}()`],
        };
      }
    }
  }

  return null;
}
