// src/scanners/dependencies/parsers/packageJsonParser.ts
// Safe, read-only parser for package.json manifests.

import { ManifestDependency, ParsedManifest } from '../types';

function extractDeps(
  section: unknown,
  scope: ManifestDependency['scope']
): ManifestDependency[] {
  if (!section || typeof section !== 'object' || Array.isArray(section)) {
    return [];
  }
  const deps: ManifestDependency[] = [];
  for (const [name, range] of Object.entries(section as Record<string, unknown>)) {
    if (typeof range === 'string' && name.trim().length > 0) {
      deps.push({ name: name.trim(), declaredRange: range.trim(), scope });
    }
  }
  return deps;
}

export function parsePackageJson(
  content: string,
  filePath: string,
  relPath: string
): ParsedManifest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    return {
      filePath,
      relPath,
      dependencies: [],
      malformed: true,
      error: `Malformed JSON in ${relPath}: ${(err as Error).message}`,
    };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      filePath,
      relPath,
      dependencies: [],
      malformed: true,
      error: `Invalid package.json in ${relPath}: root must be a JSON object`,
    };
  }

  const obj = parsed as Record<string, unknown>;
  const dependencies: ManifestDependency[] = [
    ...extractDeps(obj.dependencies, 'prod'),
    ...extractDeps(obj.devDependencies, 'dev'),
    ...extractDeps(obj.optionalDependencies, 'optional'),
    ...extractDeps(obj.peerDependencies, 'peer'),
  ];

  let license: string | undefined;
  if (typeof obj.license === 'string') {
    license = obj.license;
  } else if (
    obj.license &&
    typeof obj.license === 'object' &&
    typeof (obj.license as Record<string, unknown>).type === 'string'
  ) {
    license = (obj.license as Record<string, unknown>).type as string;
  }

  return {
    filePath,
    relPath,
    name: typeof obj.name === 'string' ? obj.name : undefined,
    version: typeof obj.version === 'string' ? obj.version : undefined,
    license,
    dependencies,
  };
}
