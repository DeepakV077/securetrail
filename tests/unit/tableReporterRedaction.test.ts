// tests/unit/tableReporterRedaction.test.ts
import { maskValue, printTableReport } from '../../src/reporter/tableReporter';
import { REDACTED_MARKER } from '../../src/utils/redaction/redactor';
import { AnalysisResult } from '../../src/types';

describe('Legacy TableReporter Redaction', () => {
  test('maskValue completely redacts short and long secrets without leaking prefixes', () => {
    expect(maskValue('abc')).toBe(REDACTED_MARKER);
    expect(maskValue('abcd')).toBe(REDACTED_MARKER);
    expect(maskValue('s3cr3t_long_value')).toBe(REDACTED_MARKER);
    expect(maskValue('s3cr3t_long_value')).not.toContain('s3c');
    expect(maskValue('s3cr3t_long_value')).not.toContain('lue');
  });

  test('maskValue returns empty string for empty values', () => {
    expect(maskValue('')).toBe('');
  });

  test('maskValue redacts synthetic credential patterns without prefix disclosure', () => {
    const synthGh = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
    const synthOpenAi = 'sk-proj-' + 'abcdefghijklmnopqrstuvwxyz123456';
    const synthAws = 'AKIA' + 'IOSFODNN7EXAMPLE';

    for (const val of [synthGh, synthOpenAi, synthAws]) {
      const masked = maskValue(val);
      expect(masked).toBe(REDACTED_MARKER);
      expect(masked).not.toContain(val.slice(0, 3));
    }
  });

  test('maskValue handles non-secret values safely without crashing or leaking', () => {
    expect(maskValue('production')).toBe(REDACTED_MARKER);
    expect(maskValue('3000')).toBe(REDACTED_MARKER);
  });

  test('printTableReport never leaks dead or duplicate variable prefixes in terminal output', () => {
    const synthSecret = 'ghp_' + 'z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4j3i2';
    const result: AnalysisResult = {
      framework: 'node',
      projectRoot: '/tmp/project',
      healthy: [{ key: 'PORT', value: '3000', file: '/tmp/project/.env', line: 1 }],
      dead: [{ key: 'DEAD_SECRET', value: synthSecret, file: '/tmp/project/.env', line: 2 }],
      missing: [],
      dynamic: [],
      warnings: [],
      empty: [],
      duplicates: [
        {
          key: 'DUP_TOKEN',
          occurrences: [
            { value: 'first_secret_val', file: '/tmp/project/.env', line: 3 },
            { value: 'second_secret_val', file: '/tmp/project/.env', line: 4 },
          ],
        },
      ],
      exampleMismatches: [],
      securityIssues: [],
      allDeclared: [],
      allUsages: [],
    };

    const logs: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(' '));
    });

    try {
      printTableReport(result, false);
    } finally {
      spy.mockRestore();
    }

    const output = logs.join('\n');
    expect(output).toContain('DEAD_SECRET');
    expect(output).toContain('DUP_TOKEN');
    expect(output).toContain('PORT');
    expect(output).toContain(REDACTED_MARKER);
    expect(output).not.toContain('ghp_');
    expect(output).not.toContain('fir****');
    expect(output).not.toContain('sec****');
  });
});
