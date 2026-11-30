import { compilePathGlob } from '../../src/utils/globMatcher';
import { compileIgnoreRules } from '../../src/utils/ignoreConfig';

test('path globs distinguish segment wildcards from globstars', () => {
  const segment = compilePathGlob('packages/*/src?.ts', { question: true });
  expect(segment('packages/a/src1.ts')).toBe(true);
  expect(segment('packages/a/b/src1.ts')).toBe(false);
  const nested = compilePathGlob('packages/**/src?.ts', { question: true, optionalDirectory: true });
  expect(nested('packages/src1.ts')).toBe(true);
  expect(nested('packages/a/b/src1.ts')).toBe(true);
  expect(nested('packages/a/src12.ts')).toBe(false);
});

test('ignore matcher preserves negations, anchoring, and literal punctuation', () => {
  const matcher = compileIgnoreRules(['generated/', '!src/generated/keep.ts', '/root-only', '[fixture]']);
  expect(matcher.isIgnored('src/generated/skip.ts', 'skip.ts', false)).toBe(true);
  expect(matcher.isIgnored('src/generated/keep.ts', 'keep.ts', false)).toBe(false);
  expect(matcher.isIgnored('dir/root-only', 'root-only', false)).toBe(false);
  expect(matcher.isIgnored('root-only', 'root-only', true)).toBe(true);
  expect(matcher.isIgnored('dir/[fixture]/child', 'child', false)).toBe(true);
});

test('a repeated-wildcard pattern has deterministic matching and rejection', () => {
  const matches = compilePathGlob('a*'.repeat(48) + 'z');
  const prefix = 'a'.repeat(192);
  expect(matches(prefix + 'z')).toBe(true);
  expect(matches(prefix + 'x')).toBe(false);
});
