import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createDefaultScannerRegistry, listRegisteredServices } from '../../src/core/engine/defaultRegistry';
import { SECURETRAIL_VERSION } from '../../src/core/version';
import { scanGitHistory } from '../../src/scanners/secrets/detectors/gitHistoryScanner';
import { readFileSafe } from '../../src/utils/filesystem/safeFs';
import { buildSafeGitEnv, SAFE_GIT_CONFIG_ARGS } from '../../src/utils/git/gitContext';

const rawFs = require('fs') as typeof fs;

describe('M13.2.3 — Execution Security & Version Consistency', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    jest.restoreAllMocks();
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeRepo(prefix: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  describe('Git subprocess environment & config hardening', () => {
    it('strips secrets and dangerous Git override env vars in buildSafeGitEnv()', () => {
      const prev = {
        OPENAI_API_KEY: process.env.OPENAI_API_KEY,
        GIT_SSH_COMMAND: process.env.GIT_SSH_COMMAND,
        GIT_EXTERNAL_DIFF: process.env.GIT_EXTERNAL_DIFF,
        GIT_CONFIG_PARAMETERS: process.env.GIT_CONFIG_PARAMETERS,
      };
      try {
        process.env.OPENAI_API_KEY = 'sk-proj-test-leak-guard';
        process.env.GIT_SSH_COMMAND = 'evil-cmd';
        process.env.GIT_EXTERNAL_DIFF = 'evil-diff';
        process.env.GIT_CONFIG_PARAMETERS = "'core.fsmonitor=evil'";

        const safeEnv = buildSafeGitEnv();
        expect(safeEnv.OPENAI_API_KEY).toBeUndefined();
        expect(safeEnv.GIT_SSH_COMMAND).toBeUndefined();
        expect(safeEnv.GIT_EXTERNAL_DIFF).toBeUndefined();
        expect(safeEnv.GIT_CONFIG_PARAMETERS).toBeUndefined();
        expect(safeEnv.GIT_TERMINAL_PROMPT).toBe('0');
        expect(safeEnv.GIT_ASKPASS).toBe('');
        expect(safeEnv.SSH_ASKPASS).toBe('');
        expect(safeEnv.GIT_CONFIG_NOSYSTEM).toBe('1');
        expect(safeEnv.GIT_ATTR_NOSYSTEM).toBe('1');
        expect(safeEnv.GIT_OPTIONAL_LOCKS).toBe('0');
        expect(safeEnv.GIT_NO_LAZY_FETCH).toBe('1');
        expect(safeEnv.GIT_ALLOW_PROTOCOL).toBe('');
      } finally {
        for (const [k, v] of Object.entries(prev)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
    });

    it('disables hooks, fsmonitor, ext protocol, credential helpers, and external diff in SAFE_GIT_CONFIG_ARGS', () => {
      const joined = SAFE_GIT_CONFIG_ARGS.join(' ');
      expect(joined).toContain('core.fsmonitor=false');
      expect(joined).toContain('core.hooksPath=');
      expect(joined).toContain('protocol.ext.allow=never');
      expect(joined).toContain('credential.helper=');
      expect(joined).toContain('diff.external=false');
    });

    it('aborts scanGitHistory cleanly when AbortSignal is already aborted', async () => {
      const root = makeRepo('st-m1323-gitabort-');
      fs.mkdirSync(path.join(root, '.git'));
      const ac = new AbortController();
      ac.abort();

      const res = await scanGitHistory(root, { abortSignal: ac.signal });
      expect(res.partial).toBe(true);
      expect(res.matches).toHaveLength(0);
    });
  });

  describe('Registered services version consistency', () => {
    it('reports SECURETRAIL_VERSION consistently across all scanners and intelligence engines', () => {
      const registry = createDefaultScannerRegistry();
      const services = listRegisteredServices(registry);

      expect(services.scanners.length).toBe(4);
      expect(services.intelligenceEngines.length).toBe(1);

      for (const s of services.scanners) {
        expect(s.version).toBe(SECURETRAIL_VERSION);
      }
      for (const e of services.intelligenceEngines) {
        expect(e.version).toBe(SECURETRAIL_VERSION);
      }
    });
  });

  describe('Bounded readFileSafe short-read reassembly', () => {
    it('reassembles short chunk reads accurately without losing bytes', () => {
      const root = makeRepo('st-m1323-shortread-');
      const payload = 'const secret = "ok";\n';
      fs.writeFileSync(path.join(root, 'short.ts'), payload);

      const bufPayload = Buffer.from(payload, 'utf8');
      let offset = 0;
      jest.spyOn(rawFs, 'readSync').mockImplementation((_fd, buffer) => {
        if (offset >= bufPayload.length) return 0;
        const n = Math.min(5, bufPayload.length - offset);
        bufPayload.copy(buffer as Buffer, 0, offset, offset + n);
        offset += n;
        return n;
      });

      const res = readFileSafe('short.ts', root, 1024);
      expect(res.ok).toBe(true);
      expect(res.content).toBe(payload);
    });
  });
});
