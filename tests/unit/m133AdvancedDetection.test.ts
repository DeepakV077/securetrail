// tests/unit/m133AdvancedDetection.test.ts
// Unit and integration tests for M13.3 Advanced Detection Accuracy (M13-ACC-001..004).

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { Scanner } from '../../src/core/engine/scanContext';
import { DependencyScanner } from '../../src/scanners/dependencies/scanner';
import { parseGoMod, parseGoSum } from '../../src/scanners/dependencies/parsers/goModParser';
import { parseRequirementsTxt } from '../../src/scanners/dependencies/parsers/requirementsTxtParser';
import { isVersionAffectedByAdvisory } from '../../src/scanners/dependencies/analyzers/versionRangeAnalyzer';
import { NormalizedAdvisory } from '../../src/scanners/dependencies/utils/advisoryNormalizer';
import { VulnerabilityProvider, VulnerabilityQuery } from '../../src/scanners/dependencies/providers/vulnerabilityProvider';
import { EnvironmentScanner } from '../../src/scanners/environment/scanner';
import { parseSastFile } from '../../src/scanners/sast/parser/astParser';
import { TaintTracker } from '../../src/scanners/sast/analysis/taintTracker';
import { SastScanner } from '../../src/scanners/sast/scanner';
import { SecretScanner } from '../../src/scanners/secrets/scanner';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeEngine(...scanners: Scanner[]): ScanEngine {
  const registry = new ScannerRegistry();
  for (const s of scanners) registry.register(s);
  return new ScanEngine(registry);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('M13.3 — M13-ACC-001 Secret Scanner Advanced Detection', () => {
  it('detects Base64 and Hex-encoded credentials and redacts both original and decoded values', async () => {
    const root = makeTempDir('st-m133-sec-enc-');
    const rawAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const b64Aws = Buffer.from(`aws_key=${rawAws}`, 'utf8').toString('base64');
    const rawPg = 'postgres://appuser:sup3rS3cretPass@db.internal:5432/prod';
    const hexPg = Buffer.from(rawPg, 'utf8').toString('hex');

    // Negative controls: generic encoded text, double-encoded secret, SHA-256 hash
    const genericB64 = Buffer.from('{"page":1,"limit":50,"theme":"dark"}', 'utf8').toString('base64');
    const doubleB64 = Buffer.from(b64Aws, 'utf8').toString('base64');
    const tokenHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

    fs.writeFileSync(
      path.join(root, 'config.ts'),
      [
        `const a = Buffer.from("${b64Aws}", "base64").toString();`,
        `const b = Buffer.from("${hexPg}", "hex").toString();`,
        `const meta = "${genericB64}";`,
        `const doubleEncoded = "${doubleB64}";`,
        `const tokenHash = "${tokenHash}";`,
      ].join('\n')
    );

    const engine = makeEngine(new SecretScanner());
    const report = await engine.run({
      root,
      scanners: ['secrets'],
      secretConfig: { allowedExtensions: ['.ts'] },
    });

    const b64Findings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-022');
    const hexFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-023');

    expect(b64Findings.length).toBe(1);
    expect(hexFindings.length).toBe(1);

    // Ensure neither original encoded token nor decoded secret leaks in redactedEvidence/description
    for (const f of [...b64Findings, ...hexFindings]) {
      expect(f.redactedEvidence ?? '').not.toContain(b64Aws);
      expect(f.redactedEvidence ?? '').not.toContain(rawAws);
      expect(f.redactedEvidence ?? '').not.toContain(hexPg);
      expect(f.redactedEvidence ?? '').not.toContain('sup3rS3cretPass');
      expect(f.description).not.toContain(rawAws);
      expect(f.description).not.toContain('sup3rS3cretPass');
    }

    // Negative controls must not produce findings
    expect(report.findings.some((f) => (f.redactedEvidence ?? '').includes(tokenHash))).toBe(false);
    expect(report.findings.length).toBe(2);
  });

  it('detects multiline JS/TS template-literal credentials and expanded provider patterns', async () => {
    const root = makeTempDir('st-m133-sec-tpl-');
    const stripeWh = ['whsec', '_9kLmN2pQrStUvWxYz4aBcDeFgHiJkLmN'].join('');
    const sbSecret = ['sb_secret', '_AbCdEfGhIjKlMnOpQrStUvWxYz9876'].join('');

    fs.writeFileSync(
      path.join(root, 'secrets.ts'),
      [
        'const dbUrl = `',
        '  postgres://admin:',
        '  MyMultilinePass99@db.example.com:5432/app',
        '`;',
        `const webhookSecret = "${stripeWh}";`,
        `const supabaseSecret = "${sbSecret}";`,
      ].join('\n')
    );

    const engine = makeEngine(new SecretScanner());
    const report = await engine.run({
      root,
      scanners: ['secrets'],
      secretConfig: { allowedExtensions: ['.ts'] },
    });

    expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-024')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-008')).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-012')).toBe(true);
  });
});

describe('M13.3 — M13-ACC-002 SAST Bounded Fixpoint & Cross-Module Taint', () => {
  it('converges multi-hop reverse-order assignments without exhausting default fixpoint budget', () => {
    const code = `
      function handler(req, el) {
        const sinkArg = hop3;
        const hop3 = hop2;
        const hop2 = hop1;
        const hop1 = req.query.cmd;
        eval(sinkArg);
      }
    `;
    const parsed = parseSastFile('test.js', 'test.js', code, {});
    expect(parsed?.ast).toBeTruthy();

    const tracker = new TaintTracker(parsed!.ast!);
    expect(tracker.getAnalysisDiagnostics().budgetExhausted).toBe(false);
  });

  it('tracks multi-hop, shadowed isolation, sanitizer preservation, and cross-module taint end-to-end', async () => {
    const root = makeTempDir('st-m133-sast-');
    fs.writeFileSync(
      path.join(root, 'sourceHelper.ts'),
      `
        export function getUntrustedInput(req: any) {
          const raw = req.query.q;
          const wrapped = raw;
          return wrapped;
        }
        export const exportedUntrusted = (req: any) => req.body.payload;
      `
    );
    fs.writeFileSync(
      path.join(root, 'controller.ts'),
      `
        import { getUntrustedInput } from './sourceHelper';
        declare const db: any;
        declare const DOMPurify: any;

        export function run(req: any, el: any) {
          // Cross-module + multi-hop
          const v1 = getUntrustedInput(req);
          const v2 = v1;
          const v3 = v2;
          db.query("SELECT * FROM users WHERE name = " + v3);

          // Shadowed safe variable (negative)
          const x = req.query.safeTest;
          {
            const x = "SELECT 1";
            db.query(x);
          }

          // Sanitizer preserved across assignment (negative for XSS)
          const cleanHtml = DOMPurify.sanitize(req.query.bio);
          el.innerHTML = cleanHtml;
        }
      `
    );

    const engine = makeEngine(new SastScanner());
    const report = await engine.run({
      root,
      scanners: ['sast'],
      sastConfig: { enabled: true },
    });

    const sqlFindings = report.findings.filter((f) => f.ruleId === 'SAST-001');
    const xssFindings = report.findings.filter((f) => f.ruleId === 'SAST-006');

    expect(sqlFindings.length).toBe(1);
    expect(xssFindings.length).toBe(0);
  });

  it('handles circular imports safely and reports dynamic imports & budget exhaustion honestly', async () => {
    const root = makeTempDir('st-m133-sast-cycle-');
    fs.writeFileSync(
      path.join(root, 'a.ts'),
      `
        import { bFn } from './b';
        export function aFn(x: any) { return bFn(x); }
        export async function loadDynamic(modName: string) {
          return await import(modName);
        }
      `
    );
    fs.writeFileSync(
      path.join(root, 'b.ts'),
      `
        import { aFn } from './a';
        export function bFn(x: any) { return aFn(x); }
      `
    );

    const engine = makeEngine(new SastScanner());
    const report = await engine.run({
      root,
      scanners: ['sast'],
      sastConfig: { enabled: true },
    });

    const diagCodes = report.scanners.flatMap((r) => r.diagnostics).map((d) => d.code);
    expect(diagCodes).toContain('SAST_CIRCULAR_IMPORT');
    expect(diagCodes).toContain('SAST_DYNAMIC_IMPORT_UNSUPPORTED');

    // Budget exhaustion reporting on TaintTracker
    const chainCode = `
      const d = c;
      const c = b;
      const b = a;
      const a = req.query.x;
    `;
    const parsed = parseSastFile('budget.js', 'budget.js', chainCode, {});
    const bounded = new TaintTracker(parsed!.ast!, { maxFixpointIterations: 2 });
    expect(bounded.getAnalysisDiagnostics().budgetExhausted).toBe(true);
  });
});

describe('M13.3 — M13-ACC-003 Extensible Dependency Ecosystems (PyPI & Go)', () => {
  it('parses requirements.txt distinguishing exact pins, unresolved ranges, and unsupported VCS/local entries', () => {
    const reqTxt = `
      # Web framework
      Flask==2.0.1
      requests[security] == 2.25.1 ; python_version >= "3.8"
      django>=3.2,<4.0
      -e git+https://github.com/org/repo.git#egg=custompkg
      -r base.txt
    `;
    const parsed = parseRequirementsTxt(reqTxt, '/repo/requirements.txt', 'requirements.txt');
    expect(parsed.ecosystem).toBe('pypi');
    expect(parsed.dependencies.length).toBe(4);

    const flask = parsed.dependencies.find((d) => d.name === 'flask')!;
    expect(flask.resolvedVersion).toBe('2.0.1');

    const django = parsed.dependencies.find((d) => d.name === 'django')!;
    expect(django.resolvedVersion).toBeUndefined();

    const custom = parsed.dependencies.find((d) => d.unsupported)!;
    expect(custom.unsupported).toBe(true);
  });

  it('parses go.mod and go.sum with indirect classification and replace directives', () => {
    const goMod = `
      module example.com/app
      go 1.21
      require (
        github.com/gin-gonic/gin v1.9.0
        golang.org/x/text v0.3.7 // indirect
        example.com/localmod v0.0.0
      )
      replace example.com/localmod => ../localmod
    `;
    const goSum = `
      github.com/gin-gonic/gin v1.9.0 h1:abc123
      golang.org/x/text v0.3.7/go.mod h1:def456
    `;
    const hashes = parseGoSum(goSum);
    const parsed = parseGoMod(goMod, '/repo/go.mod', 'go.mod', hashes);

    expect(parsed.ecosystem).toBe('go');
    const gin = parsed.dependencies.find((d) => d.name === 'github.com/gin-gonic/gin')!;
    expect(gin.resolvedVersion).toBe('v1.9.0');
    expect(gin.isDirect).toBe(true);
    expect(gin.integrity).toBe('h1:abc123');

    const text = parsed.dependencies.find((d) => d.name === 'golang.org/x/text')!;
    expect(text.isDirect).toBe(false);
    expect(text.integrity).toBe('h1:def456');

    const local = parsed.dependencies.find((d) => d.name === 'example.com/localmod')!;
    expect(local.unsupported).toBe(true);
  });

  it('evaluates PEP 440 and Go SemVer OSV advisories and scans PyPI/Go manifests offline/mocked', async () => {
    const pypiAdv: NormalizedAdvisory = {
      id: 'GHSA-pypi-1',
      ecosystem: 'PyPI',
      packageName: 'flask',
      summary: 'Test PyPI vuln',
      aliases: [],
      references: [],
      affectedVersions: [],
      fixedVersions: ['2.2.5'],
      affectedRanges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0.0' }, { fixed: '2.2.5' }] }],
    };
    expect(isVersionAffectedByAdvisory('pypi', '2.0.1', pypiAdv).affected).toBe(true);
    expect(isVersionAffectedByAdvisory('pypi', '2.2.5', pypiAdv).affected).toBe(false);

    const goAdv: NormalizedAdvisory = {
      id: 'GO-2022-0001',
      ecosystem: 'Go',
      packageName: 'golang.org/x/text',
      summary: 'Test Go vuln',
      aliases: [],
      references: [],
      affectedVersions: [],
      fixedVersions: ['v0.3.8'],
      affectedRanges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: 'v0.3.8' }] }],
    };
    expect(isVersionAffectedByAdvisory('go', 'v0.3.7', goAdv).affected).toBe(true);
    expect(isVersionAffectedByAdvisory('go', 'v0.3.8', goAdv).affected).toBe(false);

    const root = makeTempDir('st-m133-dep-');
    fs.writeFileSync(path.join(root, 'requirements.txt'), 'Flask==2.0.1\ndjango>=3.2\n');
    fs.writeFileSync(
      path.join(root, 'go.mod'),
      'module example.com/svc\ngo 1.21\nrequire golang.org/x/text v0.3.7\n'
    );

    const mockProvider: VulnerabilityProvider = {
      name: 'osv',
      async lookupBatch(queries: readonly VulnerabilityQuery[]) {
        const advisoriesByPackage = new Map<string, NormalizedAdvisory[]>();
        for (const q of queries) {
          if (q.ecosystem === 'pypi' && q.name === 'flask') {
            advisoriesByPackage.set(`pypi:flask@${q.version}`, [pypiAdv]);
          } else if (q.ecosystem === 'go' && q.name === 'golang.org/x/text') {
            advisoriesByPackage.set(`go:golang.org/x/text@${q.version}`, [goAdv]);
          }
        }
        return {
          status: 'success',
          advisoriesByPackage,
          diagnostics: [],
          unverifiedPackages: [],
        };
      },
    };

    const scanner = new DependencyScanner({}, mockProvider);
    const engine = makeEngine(scanner);
    const report = await engine.run({
      root,
      scanners: ['dependencies'],
    });

    expect(report.findings.some((f) => f.title.includes('GHSA-pypi-1'))).toBe(true);
    expect(report.findings.some((f) => f.title.includes('GO-2022-0001'))).toBe(true);
    expect(report.findings.some((f) => f.ruleId === 'DEP-009' && f.metadata?.packageName === 'django')).toBe(true);
  });
});

describe('M13.3 — M13-ACC-004 Environment Computed Keys & Dynamic Access', () => {
  it('resolves static computed keys, aliases, enums, and suppresses false unused-var findings under dynamic access', async () => {
    const root = makeTempDir('st-m133-env-');
    fs.writeFileSync(
      path.join(root, '.env.example'),
      'API_KEY=\nDB_URL=\nENUM_TOKEN=\nSTRIPE_PUB=\nUNUSED_MAYBE=\n'
    );
    fs.writeFileSync(
      path.join(root, '.env'),
      'API_KEY=real\nDB_URL=postgres://x\nENUM_TOKEN=tok\nSTRIPE_PUB=pk\n'
    );
    fs.writeFileSync(
      path.join(root, 'app.ts'),
      `
        enum EnvKeys {
          Token = 'ENUM_TOKEN',
        }
        const KEYS = { DB: 'DB_URL' } as const;
        const env = process.env;

        export function readConfig(dynKey: string) {
          const a = process.env['API_' + 'KEY'];
          const b = env[KEYS.DB];
          const c = process.env[EnvKeys.Token];
          const d = process.env[\`STRIPE_\${dynKey}\`];
          const e = process.env[dynKey];
          return { a, b, c, d, e };
        }
      `
    );

    const engine = makeEngine(new EnvironmentScanner());
    const report = await engine.run({
      root,
      scanners: ['environment'],
    });

    const diagCodes = report.scanners.flatMap((r) => r.diagnostics).map((d) => d.code);
    expect(diagCodes).toContain('ENV_DYNAMIC_ACCESS');
    expect(diagCodes).toContain('ENV_UNUSED_UNCERTAIN');

    // No false ENV-020 unused variable findings when dynamic access makes usage uncertain
    expect(report.findings.filter((f) => f.ruleId === 'ENV-020').length).toBe(0);

    // No invented variable names like dynKey
    expect(report.findings.some((f) => f.description.includes('dynKey'))).toBe(false);
  });
});
