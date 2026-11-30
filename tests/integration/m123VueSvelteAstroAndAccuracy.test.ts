import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { ConfigError } from '../../src/core/errors/scanErrors';
import { createDefaultScannerRegistry } from '../../src/core/engine/defaultRegistry';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { detectFramework } from '../../src/frameworks/detector';
import { applyFrameworkRules } from '../../src/frameworks/rules';
import * as sastAppSecurity from '../../src/scanners/sast/analyzers/appSecurityAnalyzer';

const CLI_PATH = path.resolve(__dirname, '../../dist/cli.js');

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('M12.3 Phases B, C, D — Vue/Svelte/Astro, False-Positive Corpus & Framework Correctness', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(name: string): string {
    const dir = makeTempDir(`securetrail-m123-bcd-${name}-`);
    tempDirs.push(dir);
    return dir;
  }

  describe('Phase B — Vue, Svelte & Astro Secrets + Embedded Script Extraction', () => {
    it('reports isolated embedded analyzer failures and preserves earlier findings', async () => {
      const root = makeRepo('embedded-analyzer-error');
      fs.writeFileSync(path.join(root, 'Comp.vue'), '<script>function run(req) { eval(req.query.code); }</script>');
      const mock = jest.spyOn(sastAppSecurity, 'analyzeAppSecurity').mockImplementationOnce(() => {
        throw new Error('Synthetic analyzer failure');
      });
      try {
        const report = await new ScanEngine(createDefaultScannerRegistry()).run({ root, scanners: ['sast'] });
        expect(report.findings).toEqual(expect.arrayContaining([
          expect.objectContaining({ scanner: 'sast', location: expect.objectContaining({ file: 'Comp.vue' }) }),
        ]));
        expect(report.scanners[0]).toMatchObject({
          status: 'partial',
          diagnostics: expect.arrayContaining([
            expect.objectContaining({ code: 'SAST_ANALYZER_ERROR', file: 'Comp.vue' }),
          ]),
        });
      } finally {
        mock.mockRestore();
      }
    });

    it('reports embedded AST budget failures and configured language exclusions', async () => {
      const root = makeRepo('embedded-parser-coverage');
      fs.writeFileSync(path.join(root, 'Budget.vue'), '<script>function run(req) { eval(req.query.code); }</script>');
      fs.writeFileSync(path.join(root, 'Excluded.svelte'), '<script lang="ts">const x: number = 1;</script>');
      const report = await new ScanEngine(createDefaultScannerRegistry()).run({
        root, scanners: ['sast'], sastConfig: { languages: ['js'], maxAstNodes: 1 },
      });
      expect(report.findings).toEqual([]);
      expect(report.scanners[0].diagnostics).toEqual(expect.arrayContaining([
        expect.objectContaining({ code: 'SAST_BUDGET_EXCEEDED', file: 'Budget.vue' }),
        expect.objectContaining({ code: 'SAST_LANGUAGE_EXCLUDED', file: 'Excluded.svelte' }),
      ]));
    });

    it('detects secrets and embedded SAST issues with exact line numbers while ignoring HTML comments', async () => {
      const root = makeRepo('vue-svelte-astro');
      const ghTok = ['ghp_', 'VueSvelteAstro9876543210AbCdEfGhIjKl'].join('');
      const stripeTok = ['sk_live_', '51AstroSecretKey9876543210AbCdEf'].join('');

      fs.writeFileSync(
        path.join(root, 'Comp.vue'),
        [
          '<template><div>{{ msg }}</div></template>',
          '<!-- <script>eval(userInput)</script> -->',
          '<script setup lang="ts">',
          `const gh = "${ghTok}";`,
          'function run(req: any) { eval(req.query.code); }',
          '</script>',
        ].join('\n')
      );

      fs.writeFileSync(
        path.join(root, 'Widget.svelte'),
        [
          '<script>',
          'const db = "postgresql://svc:SvelteDbPass_987654@db.internal:5432/prod";',
          'const label = "your_api_key";',
          '</script>',
          '<p>Widget</p>',
        ].join('\n')
      );

      fs.writeFileSync(
        path.join(root, 'Page.astro'),
        [
          '---',
          `const stripe = "${stripeTok}";`,
          '---',
          '<html><body>Hello</body></html>',
          '<script>',
          'const ok = 1;',
          '</script>',
        ].join('\n')
      );

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets', 'sast'], offline: true });

      const ghFinding = report.findings.find((f) => f.ruleId === 'SEC-SECRET-003' && f.location.file === 'Comp.vue');
      expect(ghFinding).toBeDefined();
      expect(ghFinding!.location.startLine).toBe(4);
      expect(ghFinding!.redactedEvidence).not.toContain(ghTok);

      const dbFinding = report.findings.find((f) => f.ruleId === 'SEC-SECRET-013' && f.location.file === 'Widget.svelte');
      expect(dbFinding).toBeDefined();
      expect(dbFinding!.location.startLine).toBe(2);

      const stripeFinding = report.findings.find((f) => f.ruleId === 'SEC-SECRET-008' && f.location.file === 'Page.astro');
      expect(stripeFinding).toBeDefined();
      expect(stripeFinding!.location.startLine).toBe(2);

      // Embedded SAST finding on line 5 of Comp.vue (not line 2 which is inside HTML comment)
      const vueEval = report.findings.find((f) => f.scanner === 'sast' && f.location.file === 'Comp.vue');
      expect(vueEval).toBeDefined();
      expect(vueEval!.location.startLine).toBe(5);
      expect(report.coverage?.scanners?.sast.isComplete).toBe(false);
    });
  });

  describe('Phase C — False-Positive Accuracy Corpus', () => {
    it('suppresses auth.invalid_password and Hindi UI labels, deduplicates Firebase keys, and preserves real secrets', async () => {
      const root = makeRepo('fp-corpus');
      const firebaseKey = ['AIza', 'SyD9xKp2mN4qR6tV8wZ1bC3dE5fG7hJ9kLm'].join('');
      const realGh = ['ghp_', 'RealCorpusToken9876543210AbCdEfGhIjK'].join('');
      const realAsciiPass = 'ProdAsciiDbPassword_987654!';

      // Positive cases (3 real findings expected, zero duplicates)
      fs.writeFileSync(
        path.join(root, 'positives.ts'),
        [
          `export const firebaseConfig = { apiKey: "${firebaseKey}", authDomain: "app.firebaseapp.com", projectId: "demo" };`,
          `export const githubToken = "${realGh}";`,
          `export const dbPassword = "${realAsciiPass}";`,
        ].join('\n')
      );

      // Negative cases (0 findings expected)
      fs.writeFileSync(
        path.join(root, 'i18n-and-errors.ts'),
        [
          'export const errCode = "auth.invalid_password";',
          'export const passwordError = "errors.password_mismatch";',
          'export const invalid_password_hi = "अमान्य पासवर्ड";',
          'export const password_hint_hi = "गलत पासवर्ड दर्ज किया गया";',
        ].join('\n')
      );

      const engine = new ScanEngine(createDefaultScannerRegistry());
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const firebaseFindings = report.findings.filter((f) => f.location.file === 'positives.ts' && f.location.startLine === 1);
      expect(firebaseFindings).toHaveLength(1);
      expect(firebaseFindings[0].ruleId).toBe('SEC-SECRET-011');
      expect(['medium', 'low']).toContain(firebaseFindings[0].severity);
      expect(firebaseFindings[0].remediation).toMatch(/referrer|allowed APIs/i);

      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-003' && f.location.startLine === 2)).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-017' && f.location.startLine === 3)).toBe(true);

      // Zero false positives on i18n-and-errors.ts
      const fpFindings = report.findings.filter((f) => f.location.file === 'i18n-and-errors.ts');
      expect(fpFindings).toHaveLength(0);
    });
  });

  describe('Phase D — Framework Detection, Overrides & Next.js Accuracy', () => {
    it('distinguishes Fastify, Koa, Express, and Vue, and rejects invalid frameworkOverride', () => {
      const makePkg = (deps: Record<string, string>) => {
        const d = makeRepo('fw');
        fs.writeFileSync(path.join(d, 'package.json'), JSON.stringify({ name: 'fw-test', dependencies: deps }));
        return d;
      };

      expect(detectFramework(makePkg({ fastify: '^4.0.0' }))).toBe('fastify');
      expect(detectFramework(makePkg({ koa: '^2.15.0' }))).toBe('koa');
      expect(detectFramework(makePkg({ express: '^4.18.0' }))).toBe('express');
      expect(detectFramework(makePkg({ vue: '^3.4.0' }))).toBe('vue');

      const badCfgRoot = makeRepo('bad-fw');
      const cfgPath = path.join(badCfgRoot, '.securetrailrc.json');
      fs.writeFileSync(cfgPath, JSON.stringify({ environment: { frameworkOverride: 'django' } }));
      expect(() => loadScanConfig(badCfgRoot, { configPath: cfgPath })).toThrow(ConfigError);

      const cliRes = spawnSync(process.execPath, [CLI_PATH, 'analyze', badCfgRoot, '--framework', 'django'], {
        encoding: 'utf8',
      });
      expect(cliRes.status).toBe(2);
    });

    it('treats Next.js Server Components, Route Handlers, Server Actions, and Middleware as server-side while flagging "use client"', () => {
      const root = makeRepo('nextjs-scoping');
      fs.mkdirSync(path.join(root, 'app', 'api', 'users'), { recursive: true });
      fs.mkdirSync(path.join(root, 'components'), { recursive: true });

      const serverComponent = path.join(root, 'app', 'page.tsx');
      const routeHandler = path.join(root, 'app', 'api', 'users', 'route.ts');
      const serverAction = path.join(root, 'app', 'actions.ts');
      const middleware = path.join(root, 'middleware.ts');
      const clientComponent = path.join(root, 'components', 'Login.tsx');

      fs.writeFileSync(serverComponent, 'export default async function Page() { return process.env.DATABASE_URL; }\n');
      fs.writeFileSync(routeHandler, 'export async function GET() { return Response.json({ ok: !!process.env.DATABASE_URL }); }\n');
      fs.writeFileSync(serverAction, '"use server";\nexport async function act() { return process.env.DATABASE_URL; }\n');
      fs.writeFileSync(middleware, 'export function middleware() { return process.env.DATABASE_URL; }\n');
      fs.writeFileSync(clientComponent, '"use client";\nexport function Login() { return process.env.DATABASE_URL; }\n');

      const declared = [{ key: 'DATABASE_URL', value: 'postgres://...', file: '.env', line: 1 }];
      const warnings = applyFrameworkRules('nextjs', declared, [
        { key: 'DATABASE_URL', file: serverComponent, line: 1, column: 0, isDynamic: false, accessPattern: 'process.env.DATABASE_URL' },
        { key: 'DATABASE_URL', file: routeHandler, line: 1, column: 0, isDynamic: false, accessPattern: 'process.env.DATABASE_URL' },
        { key: 'DATABASE_URL', file: serverAction, line: 2, column: 0, isDynamic: false, accessPattern: 'process.env.DATABASE_URL' },
        { key: 'DATABASE_URL', file: middleware, line: 1, column: 0, isDynamic: false, accessPattern: 'process.env.DATABASE_URL' },
        { key: 'DATABASE_URL', file: clientComponent, line: 2, column: 0, isDynamic: false, accessPattern: 'process.env.DATABASE_URL' },
      ]);

      expect(warnings).toHaveLength(1);
      expect(warnings[0].file).toBe(clientComponent);
    });
  });
});
