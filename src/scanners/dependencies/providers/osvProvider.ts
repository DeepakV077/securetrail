// src/scanners/dependencies/providers/osvProvider.ts
// OSV (Open Source Vulnerabilities) API provider.
// Transmits ONLY { package: { name, ecosystem }, version } — never source code or secrets.

import { sanitizeErrorMessage } from '../../../utils/redaction/redactor';
import { DependencyEcosystem } from '../types';
import { NormalizedAdvisory, normalizeOsvAdvisory } from '../utils/advisoryNormalizer';
import { VulnerabilityCache } from '../utils/cache';
import {
  VulnerabilityLookupOptions,
  VulnerabilityLookupResult,
  VulnerabilityProvider,
  VulnerabilityQuery,
} from './vulnerabilityProvider';

const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL_PREFIX = 'https://api.osv.dev/v1/vulns/';
const MAX_BATCH_SIZE = 100;
const MAX_RETRIES = 2;
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024; // 5 MB

export type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
  }
) => Promise<{
  ok: boolean;
  status: number;
  text(): Promise<string>;
}>;

export interface OsvProviderOptions {
  fetchFn?: FetchLike;
  cache?: VulnerabilityCache<NormalizedAdvisory[]>;
  detailCache?: VulnerabilityCache<Record<string, unknown>>;
  retryBaseDelayMs?: number;
}

function mapEcosystemToOsv(eco: DependencyEcosystem): string {
  switch (eco) {
    case 'npm':
      return 'npm';
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class OsvProvider implements VulnerabilityProvider {
  public readonly name = 'osv';
  private readonly fetchFn: FetchLike;
  private readonly cache: VulnerabilityCache<NormalizedAdvisory[]>;
  private readonly detailCache: VulnerabilityCache<Record<string, unknown>>;
  private readonly retryBaseDelayMs: number;

  constructor(options: OsvProviderOptions = {}) {
    this.fetchFn = options.fetchFn ?? (fetch as unknown as FetchLike);
    this.cache = options.cache ?? new VulnerabilityCache<NormalizedAdvisory[]>();
    this.detailCache = options.detailCache ?? new VulnerabilityCache<Record<string, unknown>>();
    this.retryBaseDelayMs = options.retryBaseDelayMs ?? 150;
  }

  async lookupBatch(
    queries: readonly VulnerabilityQuery[],
    options: VulnerabilityLookupOptions = {}
  ): Promise<VulnerabilityLookupResult> {
    const advisoriesByPackage = new Map<string, NormalizedAdvisory[]>();
    const diagnostics: string[] = [];
    const unverifiedPackages: string[] = [];

    if (options.enabled === false) {
      return {
        status: 'disabled',
        advisoriesByPackage,
        diagnostics: ['Vulnerability lookup is disabled by configuration.'],
        unverifiedPackages: queries.map((q) => VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version)),
      };
    }

    if (options.offline) {
      return {
        status: 'offline',
        advisoriesByPackage,
        diagnostics: ['Offline mode enabled; skipped OSV vulnerability lookup.'],
        unverifiedPackages: queries.map((q) => VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version)),
      };
    }

    if (queries.length === 0) {
      return {
        status: 'success',
        advisoriesByPackage,
        diagnostics,
        unverifiedPackages,
      };
    }

    const timeoutMs = Math.min(60_000, Math.max(200, options.timeoutMs ?? 10_000));
    const maxConcurrency = Math.min(10, Math.max(1, options.maxConcurrency ?? 5));

    // Deduplicate queries and serve from cache where available
    const uniqueQueries = new Map<string, VulnerabilityQuery>();
    for (const q of queries) {
      const key = VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version);
      const cached = this.cache.get(key);
      if (cached !== undefined) {
        advisoriesByPackage.set(key, cached);
      } else if (!uniqueQueries.has(key)) {
        uniqueQueries.set(key, q);
      }
    }

    const pending = Array.from(uniqueQueries.values());
    if (pending.length === 0) {
      return {
        status: 'success',
        advisoriesByPackage,
        diagnostics,
        unverifiedPackages,
      };
    }

    const batches: VulnerabilityQuery[][] = [];
    for (let i = 0; i < pending.length; i += MAX_BATCH_SIZE) {
      batches.push(pending.slice(i, i + MAX_BATCH_SIZE));
    }

    let failedBatches = 0;

    for (let i = 0; i < batches.length; i += maxConcurrency) {
      const wave = batches.slice(i, i + maxConcurrency);
      const results = await Promise.all(
        wave.map((batch) => this.executeBatch(batch, timeoutMs))
      );

      for (let bIdx = 0; bIdx < wave.length; bIdx++) {
        const batch = wave[bIdx];
        const res = results[bIdx];
        if (!res.ok) {
          failedBatches++;
          diagnostics.push(res.error ?? 'OSV batch lookup failed');
          for (const q of batch) {
            unverifiedPackages.push(VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version));
          }
          continue;
        }

        for (const [key, advisories] of res.advisoriesByKey.entries()) {
          this.cache.set(key, advisories);
          advisoriesByPackage.set(key, advisories);
        }
        diagnostics.push(...res.diagnostics);
      }
    }

    if (failedBatches === batches.length) {
      return {
        status: 'failed',
        advisoriesByPackage,
        diagnostics,
        unverifiedPackages,
        error: diagnostics[0] ?? 'OSV vulnerability lookup failed',
      };
    }

    if (failedBatches > 0 || diagnostics.length > 0) {
      return {
        status: failedBatches > 0 ? 'partial' : 'success',
        advisoriesByPackage,
        diagnostics,
        unverifiedPackages,
      };
    }

    return {
      status: 'success',
      advisoriesByPackage,
      diagnostics,
      unverifiedPackages,
    };
  }

  private async executeBatch(
    batch: readonly VulnerabilityQuery[],
    timeoutMs: number
  ): Promise<{
    ok: boolean;
    advisoriesByKey: Map<string, NormalizedAdvisory[]>;
    diagnostics: string[];
    error?: string;
  }> {
    const payload = {
      queries: batch.map((q) => ({
        package: {
          name: q.name,
          ecosystem: mapEcosystemToOsv(q.ecosystem),
        },
        version: q.version,
      })),
    };

    const jsonRes = await this.fetchJsonWithRetry(
      OSV_QUERYBATCH_URL,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      timeoutMs
    );

    if (!jsonRes.ok) {
      return {
        ok: false,
        advisoriesByKey: new Map(),
        diagnostics: [],
        error: jsonRes.error,
      };
    }

    const body = jsonRes.data;
    if (
      !body ||
      typeof body !== 'object' ||
      Array.isArray(body) ||
      !Array.isArray((body as Record<string, unknown>).results)
    ) {
      return {
        ok: false,
        advisoriesByKey: new Map(),
        diagnostics: [],
        error: 'Malformed OSV querybatch response: missing results array',
      };
    }

    const resultsArr = (body as { results: unknown[] }).results;
    const advisoriesByKey = new Map<string, NormalizedAdvisory[]>();
    const diagnostics: string[] = [];

    for (let i = 0; i < batch.length; i++) {
      const query = batch[i];
      const key = VulnerabilityCache.buildKey(query.ecosystem, query.name, query.version);
      const entry = resultsArr[i];

      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        advisoriesByKey.set(key, []);
        continue;
      }

      const vulnsRaw = (entry as Record<string, unknown>).vulns;
      if (!Array.isArray(vulnsRaw) || vulnsRaw.length === 0) {
        advisoriesByKey.set(key, []);
        continue;
      }

      const normalizedList: NormalizedAdvisory[] = [];
      for (const v of vulnsRaw) {
        if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
        const vObj = v as Record<string, unknown>;
        const id = typeof vObj.id === 'string' ? vObj.id : '';
        if (!id) continue;

        let fullVuln: Record<string, unknown> = vObj;
        // OSV querybatch often returns only { id, modified } without affected/aliases; hydrate from /v1/vulns/{id}
        if (!Array.isArray(vObj.affected)) {
          const hydrated = await this.fetchVulnDetail(id, timeoutMs);
          if (hydrated.ok && hydrated.data) {
            fullVuln = hydrated.data;
          } else if (hydrated.error) {
            diagnostics.push(`Failed to fetch details for advisory ${id}: ${hydrated.error}`);
          }
        }

        const norm = normalizeOsvAdvisory(fullVuln, query.ecosystem, query.name);
        if (norm) normalizedList.push(norm);
      }

      advisoriesByKey.set(key, normalizedList);
    }

    return { ok: true, advisoriesByKey, diagnostics };
  }

  private async fetchVulnDetail(
    vulnId: string,
    timeoutMs: number
  ): Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string }> {
    const safeId = encodeURIComponent(vulnId);
    const cached = this.detailCache.get(safeId);
    if (cached) return { ok: true, data: cached };

    try {
      const data = await this.detailCache.getOrFetch(safeId, async () => {
        const res = await this.fetchJsonWithRetry(
          `${OSV_VULN_URL_PREFIX}${safeId}`,
          { method: 'GET' },
          timeoutMs
        );
        if (!res.ok || !res.data || typeof res.data !== 'object' || Array.isArray(res.data)) {
          throw new Error(res.error ?? `Malformed advisory response for ${vulnId}`);
        }
        return res.data as Record<string, unknown>;
      });
      return { ok: true, data };
    } catch (err) {
      return { ok: false, error: sanitizeErrorMessage(err) };
    }
  }

  private async fetchJsonWithRetry(
    url: string,
    init: { method: string; headers?: Record<string, string>; body?: string },
    timeoutMs: number
  ): Promise<{ ok: boolean; data?: unknown; error?: string }> {
    let lastError = 'Unknown network error';

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const response = await this.fetchFn(url, {
          ...init,
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (response.status === 429 || response.status >= 500) {
          lastError = `OSV API returned HTTP ${response.status}`;
          if (attempt < MAX_RETRIES) {
            await sleep(this.retryBaseDelayMs * Math.pow(2, attempt));
            continue;
          }
          return { ok: false, error: lastError };
        }

        if (!response.ok) {
          return { ok: false, error: `OSV API returned HTTP ${response.status}` };
        }

        const text = await response.text();
        if (text.length > MAX_RESPONSE_BYTES) {
          return { ok: false, error: 'OSV API response exceeded maximum allowed size' };
        }

        try {
          const parsed = JSON.parse(text);
          return { ok: true, data: parsed };
        } catch (err) {
          return { ok: false, error: `Invalid JSON from OSV API: ${(err as Error).message}` };
        }
      } catch (err) {
        clearTimeout(timer);
        const msg = sanitizeErrorMessage(err);
        lastError = (err as Error).name === 'AbortError'
          ? `OSV API request timed out after ${timeoutMs}ms`
          : `OSV API request failed: ${msg}`;

        if (attempt < MAX_RETRIES) {
          await sleep(this.retryBaseDelayMs * Math.pow(2, attempt));
          continue;
        }
      }
    }

    return { ok: false, error: lastError };
  }
}
