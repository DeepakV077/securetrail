// tests/unit/configAndRegistry.test.ts
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { loadScanConfig } from '../../src/core/config/configLoader';
import { ConfigError } from '../../src/core/errors/scanErrors';
import { ScannerRegistry } from '../../src/core/engine/scannerRegistry';
import { RuleRegistry } from '../../src/core/rules/ruleRegistry';
import { Scanner } from '../../src/core/engine/scanContext';

describe('ConfigLoader & Registries', () => {
  test('loadScanConfig merges .securetrailignore and .securetrailrc.json', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-cfg-'));
    fs.writeFileSync(path.join(root, '.securetrailignore'), '# comment\nfixtures\n*.generated.ts\n');
    fs.writeFileSync(
      path.join(root, '.securetrailrc.json'),
      JSON.stringify({ scanners: ['secrets', 'environment'], concurrency: 2 })
    );

    const cfg = loadScanConfig(root);
    expect(cfg.scanners).toEqual(['secrets', 'environment']);
    expect(cfg.concurrency).toBe(2);
    expect(cfg.excludeDirs).toContain('fixtures');
    expect(cfg.excludeDirs).toContain('node_modules');
  });

  test('loadScanConfig throws ConfigError on malformed JSON', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'securetrail-badcfg-'));
    fs.writeFileSync(path.join(root, '.securetrailrc.json'), '{ invalid json');

    expect(() => loadScanConfig(root)).toThrow(ConfigError);
  });

  test('ScannerRegistry and RuleRegistry register and filter items', () => {
    const scannerRegistry = new ScannerRegistry();
    const dummyScanner: Scanner = {
      id: 'secrets',
      name: 'Dummy Secrets',
      version: '1.0.0',
      supportedExtensions: ['.ts'],
      async scan() {
        return { findings: [] };
      },
    };
    scannerRegistry.register(dummyScanner);
    expect(scannerRegistry.has('secrets')).toBe(true);
    expect(scannerRegistry.select(['secrets'])).toHaveLength(1);

    const ruleRegistry = new RuleRegistry();
    ruleRegistry.register({
      id: 'SEC-SECRET-001',
      name: 'OpenAIKey',
      scanner: 'secrets',
      defaultSeverity: 'critical',
      shortDescription: 'OpenAI API key detected',
      fullDescription: 'Detects OpenAI API keys.',
      remediation: 'Revoke and rotate the key.',
      tags: ['secret'],
    });
    expect(ruleRegistry.get('SEC-SECRET-001')?.defaultSeverity).toBe('critical');
    expect(ruleRegistry.list('secrets')).toHaveLength(1);
    expect(ruleRegistry.list('sast')).toHaveLength(0);
  });
});
