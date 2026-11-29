import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { ScanEngine } from '../../src/core/engine/scanEngine';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { ConfigError } from '../../src/core/errors/scanErrors';
import { normalizeScanReport } from '../../src/reporting/normalizers/reportNormalizer';
import { buildJsonReportObject } from '../../src/reporting/reporters/json/jsonReporter';
import { buildSarifReportObject, validateSarif210Structure } from '../../src/reporting/reporters/sarif/sarifReporter';
import { formatTerminalReport } from '../../src/reporting/reporters/terminal/terminalReporter';
import { EnvironmentScanner } from '../../src/scanners/environment/scanner';
import { SastScanner } from '../../src/scanners/sast/scanner';
import { SecretScanner } from '../../src/scanners/secrets/scanner';
import { decodeTextBuffer, hasBinaryMagicBytes } from '../../src/utils/filesystem/fileClassifier';
import { readFileSafe, resolveCanonicalPath, walkFilesSafe } from '../../src/utils/filesystem/safeFs';

function createTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function encodeUtf16LeBom(text: string): Buffer {
  return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, 'utf16le')]);
}

function encodeUtf16BeBom(text: string): Buffer {
  const le = Buffer.from(text, 'utf16le');
  const be = Buffer.allocUnsafe(le.length);
  for (let i = 0; i < le.length; i += 2) {
    be[i] = le[i + 1];
    be[i + 1] = le[i];
  }
  return Buffer.concat([Buffer.from([0xfe, 0xff]), be]);
}

function createSecretEngine(): ScanEngine {
  const registry = new ScannerRegistry();
  registry.register(new SecretScanner());
  return new ScanEngine(registry);
}

describe('M12.2 Stage B — Detection and Configuration Trust', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeRepo(name: string): string {
    const dir = createTempDir(`securetrail-m122-b-${name}-`);
    tempDirs.push(dir);
    return dir;
  }

  describe('B1: Encoding, BOM, Line Endings, Binary Classification & Unicode Filenames', () => {
    it('decodes UTF-8 BOM, UTF-16 LE BOM, and UTF-16 BE BOM without misclassifying as binary', () => {
      const sample = 'const dbPassword = "RealUtf16SecretValue99";\n';
      const utf8Bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(sample, 'utf-8')]);
      const utf16Le = encodeUtf16LeBom(sample);
      const utf16Be = encodeUtf16BeBom(sample);

      expect(hasBinaryMagicBytes(utf16Le)).toBe(false);
      expect(hasBinaryMagicBytes(utf16Be)).toBe(false);

      expect(decodeTextBuffer(utf8Bom)).toEqual({ ok: true, content: sample, encoding: 'utf-8-bom' });
      expect(decodeTextBuffer(utf16Le)).toEqual({ ok: true, content: sample, encoding: 'utf-16le' });
      expect(decodeTextBuffer(utf16Be)).toEqual({ ok: true, content: sample, encoding: 'utf-16be' });
    });

    it('rejects truncated UTF-16 with UNSUPPORTED_ENCODING and binary NUL files with BINARY_FILE_SKIPPED', () => {
      const root = makeRepo('b1-encoding');
      const truncPath = path.join(root, 'truncated.ts');
      const binPath = path.join(root, 'blob.txt');
      fs.writeFileSync(truncPath, Buffer.from([0xff, 0xfe, 0x61, 0x00, 0x62]));
      fs.writeFileSync(binPath, Buffer.from([0x41, 0x42, 0x00, 0x43, 0x44]));

      const truncRes = readFileSafe(truncPath, root);
      expect(truncRes.ok).toBe(false);
      expect(truncRes.diagnostic?.code).toBe('UNSUPPORTED_ENCODING');

      const binRes = readFileSafe(binPath, root);
      expect(binRes.ok).toBe(false);
      expect(binRes.diagnostic?.code).toBe('BINARY_FILE_SKIPPED');
    });

    it('detects secrets in UTF-16 LE/BE, UTF-8 BOM, CRLF/CR-only files, and Unicode filenames', async () => {
      const root = makeRepo('b1-secrets');
      const ghToken = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
      const stripeKey = ['sk_live_', '51AbCdEfGhIjKlMnOpQrStUvWxYz123456'].join('');
      const slackToken = ['xoxb-', '987654321098-', '8765432109876-', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('');

      fs.writeFileSync(
        path.join(root, 'utf16le.ts'),
        encodeUtf16LeBom(`export const token = "${ghToken}";\n`)
      );
      fs.writeFileSync(
        path.join(root, 'utf16be.ts'),
        encodeUtf16BeBom(`export const key = "${stripeKey}";\n`)
      );
      fs.writeFileSync(
        path.join(root, 'cr-only-donnée.ts'),
        `// first line\rexport const slack = "${slackToken}";\rend\r`,
        'utf-8'
      );

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.findings.some((f) => f.location.file === 'utf16le.ts' && f.ruleId === 'SEC-SECRET-003')).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'utf16be.ts' && f.ruleId === 'SEC-SECRET-008')).toBe(true);
      expect(report.findings.some((f) => f.location.file === 'cr-only-donnée.ts' && f.ruleId === 'SEC-SECRET-009')).toBe(true);
    });
  });

  describe('B2: Long-Line and Large-Content Secret Detection', () => {
    it('detects secrets past 500,000 characters and across chunk boundaries without duplicates', async () => {
      const root = makeRepo('b2-longline');
      const ghToken = ['ghp_', 'LongLine9876543210AbCdEfGhIjKlMnOpQr'].join('');
      const boundaryPwd = 'BoundarySecretPass_987654321';

      // Place one secret right across the 4096-char boundary and another past 520,000 chars
      const prefix = 'a'.repeat(4080);
      const mid = ` password = "${boundaryPwd}"; ` + 'b'.repeat(520_000);
      const content = `${prefix}${mid} const tok = "${ghToken}";\n`;
      fs.writeFileSync(path.join(root, 'minified.js'), content, 'utf-8');

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const ghFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-003');
      const pwdFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-017');

      expect(ghFindings).toHaveLength(1);
      expect(pwdFindings).toHaveLength(1);
    });

    it('avoids truncated-prefix duplicates when variable-length tokens cross the 4096-char chunk boundary', async () => {
      const root = makeRepo('b2-boundary-varlen');
      const longPat = ['github_pat_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4'].join('');
      // Start at offset 4065 so >= 22 chars of github_pat_ fall before 4096 and the rest after
      const content = 'x'.repeat(4064) + ' ' + longPat + ';\n';
      fs.writeFileSync(path.join(root, 'boundary.js'), content, 'utf-8');

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const ghFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-003');
      expect(ghFindings).toHaveLength(1);
    });

    it('detects >512-char JWT and connection string crossing chunk boundaries without duplicates', async () => {
      const root = makeRepo('b2-long-jwt-uri');
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
      const payloadObj = { sub: 'user-99', scope: 'admin:' + 'mK9pQ2rS'.repeat(85) };
      const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
      const sig = 'AbCdEfGhIjKlMnOpQrStUvWxYz9876543210';
      const longJwt = `${header}.${payload}.${sig}`; // > 850 chars
      expect(longJwt.length).toBeGreaterThan(700);

      const longDbUri = `postgresql://svc_user:RealLongDbPass_987654@${'db-node-'.repeat(70)}internal:5432/prod`;
      expect(longDbUri.length).toBeGreaterThan(580);

      // Place longJwt starting at 7900 (crossing 8192) and longDbUri starting at 14000 (crossing 14336)
      const pad1 = 'a'.repeat(7900);
      const pad2 = 'b'.repeat(14000 - 7900 - longJwt.length - 1);
      const line = `${pad1} ${longJwt} ${pad2} ${longDbUri}\n`;
      fs.writeFileSync(path.join(root, 'long-creds.ts'), line, 'utf-8');

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      const jwtFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-014');
      const uriFindings = report.findings.filter((f) => f.ruleId === 'SEC-SECRET-013');
      expect(jwtFindings).toHaveLength(1);
      expect(jwtFindings[0].location.startLine).toBe(1);
      expect(jwtFindings[0].location.startColumn).toBe(7901);
      expect(uriFindings).toHaveLength(1);
      expect(uriFindings[0].location.startLine).toBe(1);
      expect(uriFindings[0].location.startColumn).toBe(14002);
    });

    it('emits LINE_SCAN_TRUNCATED and marks coverage incomplete when a line exceeds max chunks', async () => {
      const root = makeRepo('b2-truncated-line');
      // 1024 chunks * 6144 step = 6,291,456 chars; use 6.4M chars to trigger MAX_CHUNKS_PER_LINE
      const hugeLine = 'z'.repeat(6_400_000) + '\n';
      fs.writeFileSync(path.join(root, 'huge.js'), hugeLine, 'utf-8');

      const engine = createSecretEngine();
      const report = await engine.run({
        root,
        scanners: ['secrets'],
        offline: true,
        configOverrides: { maxFileSizeBytes: 8 * 1024 * 1024 },
      });

      expect(report.overallStatus).toBe('partial');
      expect(report.coverage?.isComplete).toBe(false);
      const secretExec = report.scanners.find((s) => s.scannerId === 'secrets');
      expect(secretExec?.diagnostics.some((d) => d.code === 'LINE_SCAN_TRUNCATED')).toBe(true);
    });
  });

  describe('B3: .env export and Environment Assignment Detection', () => {
    it('detects export API_KEY, quoted/unquoted/multiline secrets, and suppresses placeholders', async () => {
      const root = makeRepo('b3-env');
      fs.writeFileSync(
        path.join(root, '.env'),
        [
          '# comment',
          'export API_KEY = "prod_api_key_real_987654321" # inline comment',
          "export DB_PASSWORD='RealDbPassword_123!'",
          'ADMIN_PASSWORD=UnquotedEnvPassword99 # trailing comment',
          'SIGNING_KEY="multiline_secret_part1',
          'multiline_secret_part2"',
          'TEST_API_KEY=your_api_key',
        ].join('\n'),
        'utf-8'
      );

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-018' && f.location.startLine === 2)).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-017' && f.location.startLine === 3)).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-017' && f.location.startLine === 4)).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-018' && f.location.startLine === 5)).toBe(true);
      expect(report.findings.some((f) => f.location.startLine === 7)).toBe(false);
    });
  });

  describe('B4: YAML Secret Detection', () => {
    it('detects nested quoted and unquoted YAML secrets while ignoring placeholders and comments', async () => {
      const root = makeRepo('b4-yaml');
      fs.writeFileSync(
        path.join(root, 'config.yml'),
        [
          '---',
          'database:',
          '  # comment password: ignored_comment_secret',
          '  password: UnquotedYamlDbPassword123 # inline comment',
          'auth:',
          '  api_key: "quoted_yaml_api_key_987654"',
          '  client_secret: changeme',
        ].join('\n'),
        'utf-8'
      );

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-017' && f.location.startLine === 4)).toBe(true);
      expect(report.findings.some((f) => f.ruleId === 'SEC-SECRET-018' && f.location.startLine === 6)).toBe(true);
      expect(report.findings.some((f) => f.location.startLine === 3)).toBe(false);
      expect(report.findings.some((f) => f.location.startLine === 7)).toBe(false);
    });
  });

  describe('B5: Strict Configuration Schema Validation', () => {
    it('rejects unknown keys, wrong capitalization, wrong types, out-of-range bounds, and prototype pollution', () => {
      const root = makeRepo('b5-config');

      const cases: Array<{ cfg: string; pattern: RegExp }> = [
        { cfg: '{"unknownTopLevel": true}', pattern: /Unknown configuration key "unknownTopLevel"/ },
        { cfg: '{"scannerTimeoutMS": 5000}', pattern: /Unknown configuration key "scannerTimeoutMS"/ },
        { cfg: '{"sast": {"unknownNested": 1}}', pattern: /Unknown configuration key "sast\.unknownNested"/ },
        { cfg: '{"sast": {"enabled": "false"}}', pattern: /Invalid "sast\.enabled": expected a boolean/ },
        { cfg: '{"sast": {"maxAstNodes": "1000"}}', pattern: /Invalid "sast\.maxAstNodes": expected an integer/ },
        { cfg: '{"concurrency": 1.5}', pattern: /Invalid "concurrency": expected an integer/ },
        { cfg: '{"concurrency": 999}', pattern: /Invalid "concurrency": expected an integer between 1 and 32/ },
        { cfg: '{"__proto__": {"polluted": true}}', pattern: /Unsafe configuration key "__proto__"/ },
        { cfg: '{"sast": {"constructor": {}}}', pattern: /Unsafe configuration key "sast\.constructor"/ },
      ];

      for (let i = 0; i < cases.length; i++) {
        const cfgPath = path.join(root, `bad-${i}.json`);
        fs.writeFileSync(cfgPath, cases[i].cfg, 'utf-8');
        expect(() => loadScanConfig(root, { configPath: cfgPath })).toThrow(ConfigError);
        expect(() => loadScanConfig(root, { configPath: cfgPath })).toThrow(cases[i].pattern);
      }
    });

    it('accepts all documented valid fields, supports ignoreProjectConfig, and never leaks allowlist secrets in errors', () => {
      const root = makeRepo('b5-valid-and-redaction');
      const secretVal = 'super_secret_allowlist_token_987654';
      fs.writeFileSync(
        path.join(root, '.securetrailrc.json'),
        JSON.stringify({
          scanners: ['secrets', 'environment', 'dependencies', 'sast'],
          excludeDirs: ['vendor'],
          include: ['src/**'],
          followSymlinks: false,
          maxFileSizeBytes: 2097152,
          maxFiles: 5000,
          concurrency: 4,
          scannerTimeoutMs: 15000,
          failOnSeverity: 'high',
          allowlist: [secretVal],
          environment: { enabled: true, requiredVars: ['NODE_ENV'] },
          dependencies: { enabled: true, offline: true, maxConcurrency: 2 },
          sast: { enabled: true, languages: ['ts', 'js'], maxAstNodes: 50000, confidenceThreshold: 'medium' },
          risk: { enabled: true, correlations: { enabled: true }, attackChains: { enabled: true, maxGraphDepth: 4 } },
        }),
        'utf-8'
      );

      const loaded = loadScanConfig(root);
      expect(loaded.scanners).toEqual(['secrets', 'environment', 'dependencies', 'sast']);
      expect(loaded.sast?.maxAstNodes).toBe(50000);
      expect(loaded.allowlist).toContain(secretVal);

      const ignored = loadScanConfig(root, { ignoreProjectConfig: true });
      expect(ignored.ignoredProjectConfig).toBe(true);
      expect(ignored.allowlist).toEqual([]);

      const badWithSecret = path.join(root, 'bad-secret.json');
      fs.writeFileSync(badWithSecret, JSON.stringify({ allowlist: [secretVal], badKey: 1 }), 'utf-8');
      try {
        loadScanConfig(root, { configPath: badWithSecret });
        throw new Error('Expected ConfigError');
      } catch (err) {
        expect(err).toBeInstanceOf(ConfigError);
        expect((err as Error).message).not.toContain(secretVal);
      }
    });
  });

  describe('B6: .securetrailignore Glob, Negation, Edge Cases & Root Escape Protection', () => {
    it('supports globs, root-anchored paths, directory/file negations, spaces, Unicode, CRLF, and rejects ..', async () => {
      const root = makeRepo('b6-ignore');
      fs.mkdirSync(path.join(root, 'sub'), { recursive: true });
      fs.mkdirSync(path.join(root, 'important-directory'), { recursive: true });
      fs.mkdirSync(path.join(root, 'spaced dir'), { recursive: true });

      fs.writeFileSync(path.join(root, 'a.js'), 'const x = 1;\n');
      fs.writeFileSync(path.join(root, 'sub', 'a.js'), 'const x = 2;\n');
      fs.writeFileSync(path.join(root, 'sub', 'keep.ts'), 'const x = 3;\n');
      fs.writeFileSync(path.join(root, 'important.js'), 'const x = 4;\n');
      fs.writeFileSync(path.join(root, 'important-directory', 'nested.js'), 'const x = 5;\n');
      fs.writeFileSync(path.join(root, 'spaced dir', 'café file.ts'), 'const x = 6;\n');
      // .gitignore should NOT affect .securetrailignore behavior
      fs.writeFileSync(path.join(root, '.gitignore'), '*.ts\n');

      const cfg = loadScanConfig(root);
      fs.writeFileSync(
        path.join(root, '.securetrailignore'),
        [
          '# comments',
          '*.js',
          '!important.js',
          'important-directory/',
          '!important-directory/nested.js',
          '/a.js',
          'spaced dir/café file.ts',
          '../escape.js',
        ].join('\r\n'),
        'utf-8'
      );

      const loaded = loadScanConfig(root);
      expect(cfg.excludeDirs.length).toBeLessThan(loaded.excludeDirs.length);

      const walk = await walkFilesSafe(root, { excludeDirs: loaded.excludeDirs });
      const canonicalRoot = resolveCanonicalPath(root);
      const relFiles = walk.files.map((f) => path.relative(canonicalRoot, f).replace(/\\/g, '/')).sort();

      expect(relFiles).toContain('important.js');
      expect(relFiles).toContain('important-directory/nested.js');
      expect(relFiles).toContain('sub/keep.ts');
      expect(relFiles).not.toContain('a.js');
      expect(relFiles).not.toContain('sub/a.js');
      expect(relFiles).not.toContain('spaced dir/café file.ts');
      expect(walk.diagnostics.some((d) => d.code === 'INVALID_IGNORE_PATTERN')).toBe(true);
    });
  });

  describe('B7: Exclusion and Coverage Transparency Across Reporters', () => {
    it('surfaces discovered, analyzed, excluded, binarySkipped, generatedSkipped, and completeness', async () => {
      const root = makeRepo('b7-coverage');
      fs.writeFileSync(path.join(root, '.securetrailignore'), 'ignored.ts\n', 'utf-8');
      fs.writeFileSync(path.join(root, 'ignored.ts'), 'const a = 1;\n', 'utf-8');
      fs.writeFileSync(path.join(root, 'app.min.js'), 'const b = 2;\n', 'utf-8');
      fs.writeFileSync(path.join(root, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
      fs.writeFileSync(path.join(root, 'clean.ts'), 'export const ok = true;\n', 'utf-8');

      const engine = createSecretEngine();
      const report = await engine.run({ root, scanners: ['secrets'], offline: true });

      expect(report.coverage).toBeDefined();
      expect(report.coverage!.excludedFiles).toBe(1);
      expect(report.coverage!.generatedFilesSkipped).toBe(1);
      expect(report.coverage!.binaryFilesSkipped).toBe(1);
      expect(report.coverage!.analyzedFiles).toBeGreaterThanOrEqual(1);
      expect(report.coverage!.discoveredFiles).toBeGreaterThanOrEqual(4);
      expect(report.coverage!.isComplete).toBe(true);

      const normalized = normalizeScanReport(report);
      const terminal = formatTerminalReport(normalized, { noColor: true });
      const jsonObj = buildJsonReportObject(normalized);
      const sarifObj = buildSarifReportObject(normalized);

      expect(terminal).toContain('binarySkipped=1');
      expect(terminal).toContain('excluded=1');
      expect(jsonObj.scan.coverage?.binaryFilesSkipped).toBe(1);
      expect(validateSarif210Structure(sarifObj).valid).toBe(true);
      expect(sarifObj.runs[0].invocations[0].toolExecutionNotifications?.some(
        (n) => n.message.text.includes('Coverage summary:')
      )).toBe(true);
    });

    it('accounts for NUL .txt, binary .js, printable+NUL binary, UTF-16 text, and truncated UTF-16 once across multiple scanners', async () => {
      const root = makeRepo('b7-authoritative-binary');
      const ghToken = ['ghp_', 'AuthBinaryVal987654321AbCdEfGhIjKlMn'].join('');

      // 3 binary files that should be skipped exactly once
      fs.writeFileSync(path.join(root, 'nul.txt'), Buffer.from('hello\0world'));
      fs.writeFileSync(path.join(root, 'binary.js'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
      fs.writeFileSync(
        path.join(root, 'fragments.bin'),
        Buffer.concat([Buffer.from('A'.repeat(700) + 'secret_fragment '), Buffer.from([0x00, 0x01, 0x02])])
      );

      // 1 valid UTF-16 LE file containing NUL bytes (must be analyzed, not skipped as binary)
      fs.writeFileSync(
        path.join(root, 'utf16-valid.ts'),
        encodeUtf16LeBom(`export const tok = "${ghToken}";\n`)
      );

      // 1 truncated UTF-16 LE file (must trigger UNSUPPORTED_ENCODING and incomplete coverage)
      fs.writeFileSync(path.join(root, 'utf16-trunc.ts'), Buffer.from([0xff, 0xfe, 0x61, 0x00, 0x62]));

      const registry = new ScannerRegistry();
      registry.register(new SecretScanner());
      registry.register(new EnvironmentScanner());
      registry.register(new SastScanner());
      const engine = new ScanEngine(registry);

      const report = await engine.run({
        root,
        scanners: ['secrets', 'environment', 'sast'],
        offline: true,
      });

      // Valid UTF-16 file was analyzed and secret was detected
      expect(report.findings.some((f) => f.location.file === 'utf16-valid.ts' && f.ruleId === 'SEC-SECRET-003')).toBe(true);

      // Binary files skipped counted exactly once (not 3x for 3 scanners)
      expect(report.coverage?.binaryFilesSkipped).toBe(3);
      expect(report.coverage?.analyzedFiles).toBe(1); // utf16-valid.ts (utf16-trunc.ts failed decoding)
      expect(report.coverage?.discoveredFiles).toBe(5);
      expect(report.coverage?.isComplete).toBe(false);
      expect(report.overallStatus).toBe('partial');

      const normalized = normalizeScanReport(report);
      const terminal = formatTerminalReport(normalized, { noColor: true });
      const jsonObj = buildJsonReportObject(normalized);
      const sarifObj = buildSarifReportObject(normalized);
      const sarifCov = (sarifObj.runs[0].invocations[0] as unknown as { properties?: { coverage?: Record<string, unknown> } }).properties?.coverage;

      expect(terminal).toContain('discovered=5 analyzed=1 excluded=0 binarySkipped=3');
      expect(jsonObj.scan.coverage?.binaryFilesSkipped).toBe(3);
      expect(jsonObj.scan.coverage?.isComplete).toBe(false);
      expect(sarifCov?.binaryFilesSkipped).toBe(3);
      expect(sarifCov?.isComplete).toBe(false);
      expect(validateSarif210Structure(sarifObj).valid).toBe(true);
    });
  });
});
