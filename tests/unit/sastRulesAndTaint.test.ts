// tests/unit/sastRulesAndTaint.test.ts
import { TaintTracker } from '../../src/scanners/sast/analysis/taintTracker';
import { analyzeAppSecurity } from '../../src/scanners/sast/analyzers/appSecurityAnalyzer';
import { analyzeInjections } from '../../src/scanners/sast/analyzers/injectionAnalyzer';
import { analyzeSsrfAndPaths } from '../../src/scanners/sast/analyzers/ssrfAndPathAnalyzer';
import { analyzeXssAndRedirects } from '../../src/scanners/sast/analyzers/xssAndRedirectAnalyzer';
import { parseSastFile } from '../../src/scanners/sast/parser/astParser';

function runAllAnalyzers(code: string, filePath = '/repo/src/handler.ts') {
  const parsed = parseSastFile(filePath, 'src/handler.ts', code)!;
  const tracker = new TaintTracker(parsed.ast!);
  return [
    ...analyzeInjections(parsed, tracker),
    ...analyzeXssAndRedirects(parsed, tracker),
    ...analyzeSsrfAndPaths(parsed, tracker),
    ...analyzeAppSecurity(parsed),
  ];
}

describe('SAST Rules, Taint Tracking & Sanitizer Semantics', () => {
  test('SAST-001: detects SQL injection concatenation, allows parameterized query', () => {
    const vuln = runAllAnalyzers(`
      function getUser(req, db) {
        const id = req.query.id;
        return db.query("SELECT * FROM users WHERE id = " + id);
      }
    `);
    expect(vuln.some((f) => f.ruleId === 'SAST-001')).toBe(true);

    const safe = runAllAnalyzers(`
      function getUser(req, db) {
        const id = req.query.id;
        return db.query("SELECT * FROM users WHERE id = $1", [id]);
      }
    `);
    expect(safe.some((f) => f.ruleId === 'SAST-001')).toBe(false);
  });

  test('SAST-002: String() does NOT clear NoSQL injection taint', () => {
    const res = runAllAnalyzers(`
      function findUser(req, User) {
        const q = String(req.body.filter);
        return User.find(q);
      }
    `);
    expect(res.some((f) => f.ruleId === 'SAST-002')).toBe(true);
  });

  test('SAST-003: detects command injection in exec(), allows execFile with arg array', () => {
    const vuln = runAllAnalyzers(`
      function run(req, cp) {
        const host = req.params.host;
        cp.exec("ping -c 1 " + host);
      }
    `);
    expect(vuln.some((f) => f.ruleId === 'SAST-003')).toBe(true);

    const safe = runAllAnalyzers(`
      function run(req, cp) {
        const host = req.params.host;
        cp.execFile("ping", ["-c", "1", host], { shell: false });
      }
    `);
    expect(safe.some((f) => f.ruleId === 'SAST-003')).toBe(false);
  });

  test('SAST-004 vs SAST-005: mutually exclusive on tainted vs non-tainted dynamic eval', () => {
    const taintedEval = runAllAnalyzers(`
      function run(req) {
        const expr = req.body.code;
        return eval(expr);
      }
    `);
    expect(taintedEval.filter((f) => f.ruleId === 'SAST-004')).toHaveLength(1);
    expect(taintedEval.filter((f) => f.ruleId === 'SAST-005')).toHaveLength(0);

    const dynamicEval = runAllAnalyzers(`
      function run(expr) {
        return eval(expr);
      }
    `);
    expect(dynamicEval.filter((f) => f.ruleId === 'SAST-004')).toHaveLength(0);
    expect(dynamicEval.filter((f) => f.ruleId === 'SAST-005')).toHaveLength(1);
  });

  test('SAST-006/007/008/009: XSS and Open Redirect with DOMPurify sanitizer check', () => {
    const vuln = runAllAnalyzers(`
      function render(req, res, el) {
        const q = req.query.name;
        el.innerHTML = q;
        res.send("<h1>" + q + "</h1>");
        res.redirect(req.query.next);
      }
    `);
    const ids = new Set(vuln.map((f) => f.ruleId));
    expect(ids).toContain('SAST-006');
    expect(ids).toContain('SAST-008');
    expect(ids).toContain('SAST-009');

    const sanitized = runAllAnalyzers(`
      function render(req, el, DOMPurify) {
        el.innerHTML = DOMPurify.sanitize(req.query.html);
      }
    `);
    expect(sanitized.some((f) => f.ruleId === 'SAST-006')).toBe(false);

    const jsxFindings = runAllAnalyzers(
      `export const C = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;`,
      '/repo/src/Comp.tsx'
    );
    expect(jsxFindings.some((f) => f.ruleId === 'SAST-007')).toBe(true);
  });

  test('SAST-010 & SAST-011: SSRF and Path Traversal (path.basename alone insufficient; path.sep containment clears)', () => {
    const vuln = runAllAnalyzers(`
      function fetchAndRead(req, fs, path) {
        fetch(req.query.url);
        const safeName = path.basename(req.params.file);
        fs.readFileSync(safeName);
      }
    `);
    expect(vuln.some((f) => f.ruleId === 'SAST-010')).toBe(true);
    expect(vuln.some((f) => f.ruleId === 'SAST-011')).toBe(true);

    const contained = runAllAnalyzers(`
      function readContained(req, fs, path) {
        const resolved = path.resolve('/safe', req.params.file);
        if (!resolved.startsWith('/safe' + path.sep)) throw new Error('bad');
        return fs.readFileSync(resolved);
      }
    `);
    expect(contained.some((f) => f.ruleId === 'SAST-011')).toBe(false);
  });

  test('SAST-012..SAST-016: Deserialization, Weak Crypto, Math.random, TLS/Cookie, CORS', () => {
    const res = runAllAnalyzers(`
      const obj = yaml.load(payload);
      const ok = JSON.parse(payload);
      const passwordHash = crypto.createHash('md5').update(pw).digest('hex');
      const fileChecksum = crypto.createHash('md5').update(buf).digest('hex');
      const sessionToken = Math.random().toString(36);
      const animationDelay = Math.random() * 100;
      const agent = new https.Agent({ rejectUnauthorized: false });
      app.use(cors({ origin: '*', credentials: true }));
    `);
    const ids = new Set(res.map((f) => f.ruleId));
    expect(ids).toContain('SAST-012');
    expect(ids).toContain('SAST-013');
    expect(ids).toContain('SAST-014');
    expect(ids).toContain('SAST-015');
    expect(ids).toContain('SAST-016');
    // Only 1 SAST-014 (sessionToken, NOT animationDelay)
    expect(res.filter((f) => f.ruleId === 'SAST-014')).toHaveLength(1);
    // Only 1 SAST-013 (passwordHash, NOT fileChecksum)
    expect(res.filter((f) => f.ruleId === 'SAST-013')).toHaveLength(1);
  });

  test('interprocedural function summaries handle propagation and recursive cycles safely', () => {
    const res = runAllAnalyzers(`
      function wrap(val) { return val; }
      function cycleA(x) { return cycleB(x); }
      function cycleB(x) { return cycleA(x); }
      function handler(req) {
        const t = wrap(req.query.cmd);
        exec(t);
        cycleA(req.query.x);
      }
    `);
    const cmdFinding = res.find((f) => f.ruleId === 'SAST-003');
    expect(cmdFinding).toBeDefined();
    expect(cmdFinding!.confidence).toBe('medium'); // multi-hop interprocedural reduces confidence
  });
});
