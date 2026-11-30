// src/scanners/dependencies/utils/versionUtils.ts
// Strict SemVer 2.0.0 parsing, comparison, and npm range matching.
// Never uses lexicographical comparison for semantic versions.

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
  raw: string;
}

const SEMVER_RE =
  /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$/;

export function parseSemver(version: string): ParsedSemver | null {
  const trimmed = version.trim();
  const m = SEMVER_RE.exec(trimmed);
  if (!m) return null;

  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }

  const prerelease = m[4] ? m[4].split('.').filter((p) => p.length > 0) : [];
  return { major, minor, patch, prerelease, raw: trimmed };
}

function comparePrereleaseIdentifiers(a: string, b: string): number {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);

  if (aNum && bNum) {
    const diff = Number(a) - Number(b);
    return diff === 0 ? 0 : diff < 0 ? -1 : 1;
  }
  if (aNum && !bNum) return -1;
  if (!aNum && bNum) return 1;
  return a === b ? 0 : a < b ? -1 : 1;
}

/**
 * Compare two SemVer strings according to SemVer 2.0.0 precedence.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b, or null if either is invalid.
 */
export function compareSemver(aStr: string, bStr: string): -1 | 0 | 1 | null {
  const a = parseSemver(aStr);
  const b = parseSemver(bStr);
  if (!a || !b) return null;

  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  const aPre = a.prerelease;
  const bPre = b.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1; // release > prerelease
  if (bPre.length === 0) return -1;

  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i++) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const cmp = comparePrereleaseIdentifiers(aPre[i], bPre[i]);
    if (cmp !== 0) return cmp as -1 | 1;
  }

  return 0;
}

function satisfiesSingleComparator(ver: ParsedSemver, comp: string): boolean {
  const t = comp.trim();
  if (!t || t === '*' || t === 'x' || t === 'X') return true;

  const match = t.match(/^(>=|<=|>|<|=)?\s*(.+)$/);
  if (!match) return false;
  const op = match[1] ?? '=';
  const targetStr = match[2].trim();

  // Handle partial x-ranges like 1.2.x or 1.x
  if (/^\d+(?:\.(?:\d+|x|X|\*))?(?:\.(?:x|X|\*))?$/.test(targetStr) && !parseSemver(targetStr)) {
    const parts = targetStr.split('.');
    const maj = Number(parts[0]);
    const min = parts[1] && parts[1] !== 'x' && parts[1] !== 'X' && parts[1] !== '*' ? Number(parts[1]) : null;
    if (op === '=') {
      if (ver.major !== maj) return false;
      if (min !== null && ver.minor !== min) return false;
      return true;
    }
  }

  const cmp = compareSemver(ver.raw, targetStr);
  if (cmp === null) return false;

  switch (op) {
    case '>=': return cmp >= 0;
    case '<=': return cmp <= 0;
    case '>':  return cmp > 0;
    case '<':  return cmp < 0;
    case '=':  return cmp === 0;
    default:   return false;
  }
}

function expandSugarComparator(token: string): string[] {
  const t = token.trim();
  if (t.startsWith('^')) {
    const v = parseSemver(t.slice(1));
    if (!v) return [t];
    let upper: string;
    if (v.major > 0) upper = `${v.major + 1}.0.0-0`;
    else if (v.minor > 0) upper = `0.${v.minor + 1}.0-0`;
    else upper = `0.0.${v.patch + 1}-0`;
    return [`>=${v.raw}`, `<${upper}`];
  }
  if (t.startsWith('~')) {
    const v = parseSemver(t.slice(1));
    if (!v) return [t];
    const upper = `${v.major}.${v.minor + 1}.0-0`;
    return [`>=${v.raw}`, `<${upper}`];
  }
  return [t];
}

export function satisfiesNpmRange(versionStr: string, rangeStr: string): boolean | null {
  const ver = parseSemver(versionStr);
  if (!ver) return null;

  const orClauses = rangeStr.split('||').map((c) => c.trim()).filter(Boolean);
  if (orClauses.length === 0) return null;

  for (const clause of orClauses) {
    // Hyphen range: "1.0.0 - 2.0.0"
    const hyphen = clause.match(/^(\S+)\s+-\s+(\S+)$/);
    if (hyphen) {
      const okLow = satisfiesSingleComparator(ver, `>=${hyphen[1]}`);
      const okHigh = satisfiesSingleComparator(ver, `<=${hyphen[2]}`);
      if (okLow && okHigh) return true;
      continue;
    }

    const tokens = clause.split(/\s+/).filter(Boolean);
    const comparators = tokens.flatMap(expandSugarComparator);
    if (comparators.every((c) => satisfiesSingleComparator(ver, c))) {
      return true;
    }
  }

  return false;
}

export interface ParsedPep440 {
  epoch: number;
  release: number[];
  preType: 'a' | 'b' | 'rc' | null;
  preNum: number;
  post: number | null;
  dev: number | null;
  raw: string;
}

const PEP440_RE =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-._]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:[-._]?post(\d+)|-(\d+))?(?:[-._]?dev(\d*))?(?:\+[A-Za-z0-9._-]+)?$/i;

export function parsePep440(version: string): ParsedPep440 | null {
  const trimmed = version.trim();
  const m = trimmed.match(PEP440_RE);
  if (!m) return null;

  const epoch = m[1] ? Number(m[1]) : 0;
  const release = m[2].split('.').map(Number);

  let preType: 'a' | 'b' | 'rc' | null = null;
  let preNum = 0;
  if (m[3]) {
    const rawPre = m[3].toLowerCase();
    if (rawPre === 'a' || rawPre === 'alpha') preType = 'a';
    else if (rawPre === 'b' || rawPre === 'beta') preType = 'b';
    else preType = 'rc';
    preNum = m[4] ? Number(m[4]) : 0;
  }

  const post = m[5] !== undefined ? Number(m[5]) : m[6] !== undefined ? Number(m[6]) : null;
  const dev = m[7] !== undefined ? (m[7] ? Number(m[7]) : 0) : null;

  return { epoch, release, preType, preNum, post, dev, raw: trimmed };
}

export function comparePep440(aStr: string, bStr: string): -1 | 0 | 1 | null {
  const a = parsePep440(aStr);
  const b = parsePep440(bStr);
  if (!a || !b) return null;

  if (a.epoch !== b.epoch) return a.epoch < b.epoch ? -1 : 1;

  const maxLen = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < maxLen; i++) {
    const av = a.release[i] ?? 0;
    const bv = b.release[i] ?? 0;
    if (av !== bv) return av < bv ? -1 : 1;
  }

  // PEP 440 ordering within same release:
  // .devN < pre-release (a/b/rc) < final < .postN
  const rank = (v: ParsedPep440): number => {
    if (v.dev !== null && v.preType === null && v.post === null) return 0;
    if (v.preType !== null) return 1;
    if (v.post !== null) return 3;
    return 2;
  };
  const ra = rank(a);
  const rb = rank(b);
  if (ra !== rb) return ra < rb ? -1 : 1;

  if (ra === 0) {
    if (a.dev !== b.dev) return a.dev! < b.dev! ? -1 : 1;
    return 0;
  }
  if (ra === 1) {
    const preOrder = { a: 0, b: 1, rc: 2 } as const;
    if (preOrder[a.preType!] !== preOrder[b.preType!]) {
      return preOrder[a.preType!] < preOrder[b.preType!] ? -1 : 1;
    }
    if (a.preNum !== b.preNum) return a.preNum < b.preNum ? -1 : 1;
    if ((a.dev !== null) !== (b.dev !== null)) return a.dev !== null ? -1 : 1;
    if (a.dev !== null && b.dev !== null && a.dev !== b.dev) return a.dev < b.dev ? -1 : 1;
    return 0;
  }
  if (ra === 3) {
    if (a.post !== b.post) return a.post! < b.post! ? -1 : 1;
    return 0;
  }
  return 0;
}

export function normalizeGoVersion(version: string): string {
  const trimmed = version.trim().replace(/\+incompatible$/i, '');
  return trimmed.startsWith('v') ? trimmed.slice(1) : trimmed;
}

export function isValidEcosystemVersion(
  ecosystem: 'npm' | 'pypi' | 'go',
  version: string
): boolean {
  if (ecosystem === 'npm') return parseSemver(version) !== null;
  if (ecosystem === 'pypi') return parsePep440(version) !== null;
  return parseSemver(normalizeGoVersion(version)) !== null;
}

export function compareEcosystemVersions(
  ecosystem: 'npm' | 'pypi' | 'go',
  a: string,
  b: string
): -1 | 0 | 1 | null {
  if (ecosystem === 'npm') return compareSemver(a, b);
  if (ecosystem === 'pypi') return comparePep440(a, b);
  return compareSemver(normalizeGoVersion(a), normalizeGoVersion(b));
}
