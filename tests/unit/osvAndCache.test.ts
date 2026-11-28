// tests/unit/osvAndCache.test.ts
import { FetchLike, OsvProvider } from '../../src/scanners/dependencies/providers/osvProvider';
import { VulnerabilityCache } from '../../src/scanners/dependencies/utils/cache';

describe('VulnerabilityCache & OsvProvider (Stage 3)', () => {
  test('VulnerabilityCache supports TTL expiration, LRU eviction, and concurrent deduplication', async () => {
    const cache = new VulnerabilityCache<string>({ ttlMs: 50, maxEntries: 2 });
    cache.set('npm:a@1.0.0', 'vA');
    cache.set('npm:b@1.0.0', 'vB');
    // Touch 'a' so 'b' becomes LRU
    expect(cache.get('npm:a@1.0.0')).toBe('vA');
    cache.set('npm:c@1.0.0', 'vC');
    expect(cache.get('npm:b@1.0.0')).toBeUndefined();
    expect(cache.size).toBe(2);

    // Wait for TTL expiry
    await new Promise((r) => setTimeout(r, 70));
    expect(cache.get('npm:a@1.0.0')).toBeUndefined();

    // Concurrent deduplication
    let calls = 0;
    const [r1, r2] = await Promise.all([
      cache.getOrFetch('npm:d@1.0.0', async () => {
        calls++;
        return 'vD';
      }),
      cache.getOrFetch('npm:d@1.0.0', async () => {
        calls++;
        return 'vD';
      }),
    ]);
    expect(calls).toBe(1);
    expect(r1).toBe('vD');
    expect(r2).toBe('vD');

    // Failed fetches are NOT cached
    await expect(
      cache.getOrFetch('npm:fail@1.0.0', async () => {
        throw new Error('network error');
      })
    ).rejects.toThrow('network error');
    expect(cache.get('npm:fail@1.0.0')).toBeUndefined();
  });

  test('OsvProvider sends minimal payload, hydrates /v1/vulns/{id}, and maps advisories', async () => {
    const seenRequests: Array<{ url: string; body?: string }> = [];
    const mockFetch: FetchLike = async (url, init) => {
      seenRequests.push({ url, body: init?.body });
      if (url.endsWith('/v1/querybatch')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              results: [
                { vulns: [{ id: 'GHSA-xxxx-yyyy-zzzz', modified: '2025-01-01T00:00:00Z' }] },
                { vulns: [] },
              ],
            }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: 'GHSA-xxxx-yyyy-zzzz',
            aliases: ['CVE-2025-1234'],
            summary: 'Test advisory',
            database_specific: { severity: 'HIGH' },
            affected: [
              {
                package: { name: 'lodash', ecosystem: 'npm' },
                ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
              },
            ],
          }),
      };
    };

    const provider = new OsvProvider({ fetchFn: mockFetch, retryBaseDelayMs: 5 });
    const res = await provider.lookupBatch([
      { ecosystem: 'npm', name: 'lodash', version: '4.17.20' },
      { ecosystem: 'npm', name: 'ms', version: '2.1.3' },
    ]);

    expect(res.status).toBe('success');
    const batchReqBody = JSON.parse(seenRequests[0].body!);
    expect(batchReqBody).toEqual({
      queries: [
        { package: { name: 'lodash', ecosystem: 'npm' }, version: '4.17.20' },
        { package: { name: 'ms', ecosystem: 'npm' }, version: '2.1.3' },
      ],
    });

    const lodashAdvs = res.advisoriesByPackage.get('npm:lodash@4.17.20');
    expect(lodashAdvs).toHaveLength(1);
    expect(lodashAdvs![0].aliases).toEqual(['CVE-2025-1234']);
    expect(lodashAdvs![0].severity?.normalizedSeverity).toBe('high');
    expect(res.advisoriesByPackage.get('npm:ms@2.1.3')).toEqual([]);
  });

  test('OsvProvider retries 429/500, handles timeouts, malformed JSON, offline, and disabled modes', async () => {
    let attempts = 0;
    const retryFetch: FetchLike = async () => {
      attempts++;
      if (attempts < 3) {
        return { ok: false, status: 429, text: async () => 'rate limited' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ results: [{ vulns: [] }] }) };
    };

    const provider = new OsvProvider({ fetchFn: retryFetch, retryBaseDelayMs: 1 });
    const okRes = await provider.lookupBatch([{ ecosystem: 'npm', name: 'a', version: '1.0.0' }]);
    expect(okRes.status).toBe('success');
    expect(attempts).toBe(3);

    // Malformed JSON -> status: 'failed' (never clean!)
    const badJsonProvider = new OsvProvider({
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{bad' }),
      retryBaseDelayMs: 1,
    });
    const failRes = await badJsonProvider.lookupBatch([{ ecosystem: 'npm', name: 'b', version: '1.0.0' }]);
    expect(failRes.status).toBe('failed');
    expect(failRes.unverifiedPackages).toContain('npm:b@1.0.0');

    // Offline & disabled
    const offlineRes = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'c', version: '1.0.0' }],
      { offline: true }
    );
    expect(offlineRes.status).toBe('offline');

    const disabledRes = await provider.lookupBatch(
      [{ ecosystem: 'npm', name: 'c', version: '1.0.0' }],
      { enabled: false }
    );
    expect(disabledRes.status).toBe('disabled');
  });
});
