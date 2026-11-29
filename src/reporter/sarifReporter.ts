// src/reporter/sarifReporter.ts
// SARIF (Static Analysis Results Interchange Format) output.
// GitHub's Code Scanning natively understands SARIF — upload results and they
// appear as inline annotations on your PR diffs.

import { AnalysisResult, EnvVar, EnvUsage, FrameworkWarning } from '../types';
import { computeFingerprint } from '../core/findings/fingerprint';
import { normalizeReportPath, toSarifUri } from '../reporting/utils/pathNormalizer';
import { SECURETRAIL_VERSION } from '../core/version';

const TOOL_NAME = 'securetrail';
const TOOL_VERSION = SECURETRAIL_VERSION;
const TOOL_URI = 'https://github.com/DeepakV077/securetrail';

export function generateSarifReport(result: AnalysisResult): object {
  const results: object[] = [];

  // Dead variables
  for (const v of result.dead) {
    results.push(makeDeadVarResult(v, result.projectRoot));
  }

  // Missing variables
  for (const u of result.missing) {
    results.push(makeMissingVarResult(u, result.projectRoot));
  }

  // Framework warnings
  for (const w of result.warnings) {
    results.push(makeWarningResult(w, result.projectRoot));
  }

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: TOOL_URI,
            rules: [
              {
                id: 'securetrail001',
                name: 'DeadEnvVariable',
                shortDescription: { text: 'Dead environment variable' },
                fullDescription: {
                  text: 'An environment variable is declared in .env but never referenced in source code.',
                },
                helpUri: `${TOOL_URI}#securetrail001`,
                properties: { tags: ['correctness', 'maintainability'] },
              },
              {
                id: 'securetrail002',
                name: 'MissingEnvVariable',
                shortDescription: { text: 'Missing environment variable' },
                fullDescription: {
                  text: 'An environment variable is referenced in source code but not declared in .env.',
                },
                helpUri: `${TOOL_URI}#securetrail002`,
                properties: { tags: ['correctness', 'reliability'] },
              },
              {
                id: 'securetrail003',
                name: 'FrameworkMisconfiguration',
                shortDescription: { text: 'Framework env var misconfiguration' },
                fullDescription: {
                  text: 'An environment variable is used in a way that violates framework conventions.',
                },
                helpUri: `${TOOL_URI}#securetrail003`,
                properties: { tags: ['correctness', 'security'] },
              },
            ],
          },
        },
        results,
      },
    ],
  };
}

export function printSarifReport(result: AnalysisResult): void {
  console.log(JSON.stringify(generateSarifReport(result), null, 2));
}

function buildLocation(projectRoot: string, rawFile: string, startLine: number, startColumn?: number) {
  const relPosix = normalizeReportPath(projectRoot, rawFile);
  const uri = toSarifUri(relPosix);
  const region: { startLine: number; startColumn?: number } = {
    startLine: Math.max(1, startLine),
  };
  if (startColumn !== undefined && startColumn >= 1) {
    region.startColumn = startColumn;
  }
  return {
    relPosix,
    location: {
      physicalLocation: {
        artifactLocation: {
          uri,
        },
        region,
      },
    },
  };
}

function buildPartialFingerprints(
  ruleId: string,
  relPosix: string,
  startLine: number,
  discriminator: string
): Record<string, string> {
  const fp = computeFingerprint({
    scanner: 'legacy-env',
    ruleId,
    file: relPosix,
    startLine: Math.max(1, startLine),
    discriminator,
  });
  return {
    'securetrail/v1': fp,
  };
}

function makeDeadVarResult(v: EnvVar, projectRoot: string): object {
  const line = v.line ?? 1;
  const { relPosix, location } = buildLocation(projectRoot, v.file, line);
  return {
    ruleId: 'securetrail001',
    level: 'warning',
    message: {
      text: `"${v.key}" is declared in .env but never used in source code. Consider removing it.`,
    },
    locations: [location],
    partialFingerprints: buildPartialFingerprints('securetrail001', relPosix, line, v.key),
  };
}

function makeMissingVarResult(u: EnvUsage, projectRoot: string): object {
  const line = u.line ?? 1;
  const { relPosix, location } = buildLocation(projectRoot, u.file, line, u.column + 1);
  return {
    ruleId: 'securetrail002',
    level: 'error',
    message: {
      text: `"${u.key}" is accessed via ${u.accessPattern} but is not declared in .env. This will be undefined at runtime.`,
    },
    locations: [location],
    partialFingerprints: buildPartialFingerprints('securetrail002', relPosix, line, u.key),
  };
}

function makeWarningResult(w: FrameworkWarning, projectRoot: string): object {
  const line = w.line ?? 1;
  const relPosix = w.file ? normalizeReportPath(projectRoot, w.file) : '.';
  const locations = w.file
    ? [buildLocation(projectRoot, w.file, line).location]
    : [];

  return {
    ruleId: 'securetrail003',
    level: w.severity === 'error' ? 'error' : 'warning',
    message: { text: w.message },
    locations,
    partialFingerprints: buildPartialFingerprints(
      'securetrail003',
      relPosix,
      line,
      `${w.key}:${w.severity}`
    ),
  };
}
