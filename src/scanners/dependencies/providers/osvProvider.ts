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

export interface FetchResponseLike {
    ok: boolean;
    status: number;
    text(): Promise<string>;
    body?: {
        getReader?: () => {
            read(): Promise<{ done: boolean; value?: Uint8Array }>;
            cancel?: () => Promise<void>;
        };
    } | null;
}

export type FetchLike = (
    input: string,
    init?: {
        method?: string;
        headers?: Record<string, string>;
        body?: string;
        signal?: AbortSignal;
    }
) => Promise<FetchResponseLike>;

export interface OsvProviderOptions {
    fetchFn?: FetchLike;
    cache?: VulnerabilityCache<NormalizedAdvisory[]>;
    detailCache?: VulnerabilityCache<Record<string, unknown>>;
    retryBaseDelayMs?: number;
    maxResponseBytes?: number;
}

class ResponseTooLargeError extends Error {
    constructor() {
        super('OSV API response exceeded maximum allowed size');
        this.name = 'ResponseTooLargeError';
    }
}

async function readResponseTextBounded(
    response: FetchResponseLike,
    maxBytes: number,
    signal: AbortSignal
): Promise<string> {
    if (signal.aborted) {
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        throw err;
    }

    let onAbort: (() => void) | undefined;
    const abortPromise = new Promise<never>((_, reject) => {
        onAbort = () => {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            reject(err);
        };
        signal.addEventListener('abort', onAbort, { once: true });
    });

    try {
        if (response.body && typeof response.body.getReader === 'function') {
            const reader = response.body.getReader();
            const chunks: Uint8Array[] = [];
            let totalBytes = 0;
            try {
                while (true) {
                    const { done, value } = await Promise.race([reader.read(), abortPromise]);
                    if (done) break;
                    if (value) {
                        totalBytes += value.byteLength;
                        if (totalBytes > maxBytes) {
                            await reader.cancel?.().catch(() => { });
                            throw new ResponseTooLargeError();
                        }
                        chunks.push(value);
                    }
                }
            } catch (err) {
                await reader.cancel?.().catch(() => { });
                throw err;
            }
            return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString('utf8');
        }

        const text = await Promise.race([response.text(), abortPromise]);
        if (Buffer.byteLength(text, 'utf8') > maxBytes) {
            throw new ResponseTooLargeError();
        }
        return text;
    } finally {
        if (onAbort) signal.removeEventListener('abort', onAbort);
    }
}

function mapEcosystemToOsv(eco: DependencyEcosystem): string {
    switch (eco) {
        case 'npm':
            return 'npm';
        case 'pypi':
            return 'PyPI';
        case 'go':
            return 'Go';
    }
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) return Promise.resolve();
    return new Promise((resolve) => {
        let settled = false;
        const onAbort = () => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            resolve();
        };
        const timer = setTimeout(() => {
            if (settled) return;
            settled = true;
            if (signal) signal.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        if (signal) {
            signal.addEventListener('abort', onAbort, { once: true });
        }
    });
}

export class OsvProvider implements VulnerabilityProvider {
    public readonly name = 'osv';
    private readonly fetchFn: FetchLike;
    private readonly cache: VulnerabilityCache<NormalizedAdvisory[]>;
    private readonly detailCache: VulnerabilityCache<Record<string, unknown>>;
    private readonly retryBaseDelayMs: number;
    private readonly maxResponseBytes: number;

    constructor(options: OsvProviderOptions = {}) {
        this.fetchFn = options.fetchFn ?? (fetch as unknown as FetchLike);
        this.cache = options.cache ?? new VulnerabilityCache<NormalizedAdvisory[]>();
        this.detailCache = options.detailCache ?? new VulnerabilityCache<Record<string, unknown>>();
        this.retryBaseDelayMs = options.retryBaseDelayMs ?? 150;
        this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? MAX_RESPONSE_BYTES);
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

        if (options.abortSignal?.aborted) {
            return {
                status: 'failed',
                advisoriesByPackage,
                diagnostics: ['OSV vulnerability lookup cancelled.'],
                unverifiedPackages: queries.map((q) => VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version)),
                error: 'OSV vulnerability lookup cancelled',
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
        const rawEntries: Array<{
            key: string;
            query: VulnerabilityQuery;
            vulns: Array<Record<string, unknown>>;
        }> = [];
        const idsNeedingHydration: string[] = [];
        const seenHydrationIds = new Set<string>();

        for (let i = 0; i < batches.length; i += maxConcurrency) {
            if (options.abortSignal?.aborted) {
                const remainingBatches = batches.slice(i);
                failedBatches += remainingBatches.length;
                diagnostics.push('OSV vulnerability lookup cancelled.');
                for (const rem of remainingBatches) {
                    for (const q of rem) {
                        unverifiedPackages.push(VulnerabilityCache.buildKey(q.ecosystem, q.name, q.version));
                    }
                }
                break;
            }

            const wave = batches.slice(i, i + maxConcurrency);
            const results = await Promise.all(
                wave.map((batch) => this.executeQueryBatch(batch, timeoutMs, options.abortSignal))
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

                for (const entry of res.entries) {
                    rawEntries.push(entry);
                    for (const vObj of entry.vulns) {
                        const id = typeof vObj.id === 'string' ? vObj.id : '';
                        if (!id || Array.isArray(vObj.affected)) continue;
                        const safeId = encodeURIComponent(id);
                        if (!this.detailCache.get(safeId) && !seenHydrationIds.has(id)) {
                            seenHydrationIds.add(id);
                            idsNeedingHydration.push(id);
                        }
                    }
                }
            }
        }

        // Phase 2: Bounded-concurrency, deduplicated vulnerability-detail hydration
        const hydratedById = new Map<string, { ok: boolean; data?: Record<string, unknown>; error?: string }>();
        if (idsNeedingHydration.length > 0 && !options.abortSignal?.aborted) {
            let nextIdx = 0;
            const workerCount = Math.min(maxConcurrency, idsNeedingHydration.length);
            const workers = Array.from({ length: workerCount }, async () => {
                while (true) {
                    if (options.abortSignal?.aborted) return;
                    const idx = nextIdx++;
                    if (idx >= idsNeedingHydration.length) return;
                    const vulnId = idsNeedingHydration[idx];
                    const detailRes = await this.fetchVulnDetail(vulnId, timeoutMs, options.abortSignal);
                    hydratedById.set(vulnId, detailRes);
                }
            });
            await Promise.all(workers);
        }

        // Phase 3: Deterministic normalization and safe caching
        for (const entry of rawEntries) {
            const normalizedList: NormalizedAdvisory[] = [];
            let hasIncompleteHydration = false;

            for (const vObj of entry.vulns) {
                const id = typeof vObj.id === 'string' ? vObj.id : '';
                if (!id) continue;

                let fullVuln: Record<string, unknown> = vObj;
                if (!Array.isArray(vObj.affected)) {
                    const cachedDetail = this.detailCache.get(encodeURIComponent(id));
                    if (cachedDetail) {
                        fullVuln = cachedDetail;
                    } else {
                        const hydrated = hydratedById.get(id);
                        if (hydrated?.ok && hydrated.data) {
                            fullVuln = hydrated.data;
                        } else {
                            hasIncompleteHydration = true;
                            const reason = hydrated?.error ?? (options.abortSignal?.aborted ? 'OSV API request cancelled' : 'Detail unavailable');
                            diagnostics.push(`Failed to fetch details for advisory ${id}: ${reason}`);
                        }
                    }
                }

                const norm = normalizeOsvAdvisory(fullVuln, entry.query.ecosystem, entry.query.name);
                if (norm) normalizedList.push(norm);
            }

            advisoriesByPackage.set(entry.key, normalizedList);
            if (hasIncompleteHydration || options.abortSignal?.aborted) {
                unverifiedPackages.push(entry.key);
            } else {
                this.cache.set(entry.key, normalizedList);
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

        if (failedBatches > 0 || unverifiedPackages.length > 0 || diagnostics.length > 0) {
            return {
                status: failedBatches > 0 || unverifiedPackages.length > 0 ? 'partial' : 'success',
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

    private async executeQueryBatch(
        batch: readonly VulnerabilityQuery[],
        timeoutMs: number,
        abortSignal?: AbortSignal
    ): Promise<{
        ok: boolean;
        entries: Array<{ key: string; query: VulnerabilityQuery; vulns: Array<Record<string, unknown>> }>;
        error?: string;
        aborted?: boolean;
    }> {
        if (abortSignal?.aborted) {
            return {
                ok: false,
                entries: [],
                error: 'OSV API request cancelled',
                aborted: true,
            };
        }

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
            timeoutMs,
            abortSignal
        );

        if (!jsonRes.ok) {
            return {
                ok: false,
                entries: [],
                error: jsonRes.error,
                aborted: jsonRes.aborted,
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
                entries: [],
                error: 'Malformed OSV querybatch response: missing results array',
            };
        }

        const resultsArr = (body as { results: unknown[] }).results;
        const entries: Array<{ key: string; query: VulnerabilityQuery; vulns: Array<Record<string, unknown>> }> = [];

        for (let i = 0; i < batch.length; i++) {
            const query = batch[i];
            const key = VulnerabilityCache.buildKey(query.ecosystem, query.name, query.version);
            const entry = resultsArr[i];

            if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
                entries.push({ key, query, vulns: [] });
                continue;
            }

            const vulnsRaw = (entry as Record<string, unknown>).vulns;
            if (!Array.isArray(vulnsRaw) || vulnsRaw.length === 0) {
                entries.push({ key, query, vulns: [] });
                continue;
            }

            const validVulns: Array<Record<string, unknown>> = [];
            for (const v of vulnsRaw) {
                if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
                const vObj = v as Record<string, unknown>;
                if (typeof vObj.id === 'string' && vObj.id.length > 0) {
                    validVulns.push(vObj);
                }
            }
            entries.push({ key, query, vulns: validVulns });
        }

        return { ok: true, entries };
    }

    private async fetchVulnDetail(
        vulnId: string,
        timeoutMs: number,
        abortSignal?: AbortSignal
    ): Promise<{ ok: boolean; data?: Record<string, unknown>; error?: string }> {
        if (abortSignal?.aborted) {
            return { ok: false, error: 'OSV API request cancelled' };
        }
        const safeId = encodeURIComponent(vulnId);
        const cached = this.detailCache.get(safeId);
        if (cached) return { ok: true, data: cached };

        try {
            const data = await this.detailCache.getOrFetch(safeId, async () => {
                const res = await this.fetchJsonWithRetry(
                    `${OSV_VULN_URL_PREFIX}${safeId}`,
                    { method: 'GET' },
                    timeoutMs,
                    abortSignal
                );
                if (
                    !res.ok ||
                    !res.data ||
                    typeof res.data !== 'object' ||
                    Array.isArray(res.data) ||
                    typeof (res.data as Record<string, unknown>).id !== 'string'
                ) {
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
        timeoutMs: number,
        parentSignal?: AbortSignal
    ): Promise<{ ok: boolean; data?: unknown; error?: string; aborted?: boolean }> {
        if (parentSignal?.aborted) {
            return { ok: false, aborted: true, error: 'OSV API request cancelled' };
        }

        let lastError = 'Unknown network error';

        for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
            if (parentSignal?.aborted) {
                return { ok: false, aborted: true, error: 'OSV API request cancelled' };
            }

            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), timeoutMs);
            const onParentAbort = () => controller.abort(parentSignal?.reason);
            if (parentSignal) {
                parentSignal.addEventListener('abort', onParentAbort, { once: true });
            }

            try {
                const response = await this.fetchFn(url, {
                    ...init,
                    signal: controller.signal,
                });

                if (response.status === 429 || response.status >= 500) {
                    clearTimeout(timer);
                    if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);
                    lastError = `OSV API returned HTTP ${response.status}`;
                    if (attempt < MAX_RETRIES && !parentSignal?.aborted) {
                        await sleep(this.retryBaseDelayMs * Math.pow(2, attempt), parentSignal);
                        continue;
                    }
                    return { ok: false, error: lastError };
                }

                if (!response.ok) {
                    clearTimeout(timer);
                    if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);
                    return { ok: false, error: `OSV API returned HTTP ${response.status}` };
                }

                const text = await readResponseTextBounded(
                    response,
                    this.maxResponseBytes,
                    controller.signal
                );
                clearTimeout(timer);
                if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);

                try {
                    const parsed = JSON.parse(text);
                    return { ok: true, data: parsed };
                } catch (err) {
                    return { ok: false, error: `Invalid JSON from OSV API: ${(err as Error).message}` };
                }
            } catch (err) {
                clearTimeout(timer);
                if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);

                if (err instanceof ResponseTooLargeError) {
                    return { ok: false, error: err.message };
                }

                if (parentSignal?.aborted) {
                    return { ok: false, aborted: true, error: 'OSV API request cancelled' };
                }

                const msg = sanitizeErrorMessage(err);
                lastError = (err as Error).name === 'AbortError'
                    ? `OSV API request timed out after ${timeoutMs}ms`
                    : `OSV API request failed: ${msg}`;

                if (attempt < MAX_RETRIES && !parentSignal?.aborted) {
                    await sleep(this.retryBaseDelayMs * Math.pow(2, attempt), parentSignal);
                    continue;
                }
            }
        }

        return { ok: false, error: lastError };
    }
}
