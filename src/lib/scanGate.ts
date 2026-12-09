import { createHash } from 'node:crypto';

export interface GateCheckResult {
  ok: boolean;
  status?: number;
  error?: string;
  retryAfterSec?: number;
  clientIp: string;
}

interface CacheEntry {
  expiresAt: number;
  payload: unknown;
}

const IP_WINDOW_MS = 60_000;
const IP_MAX_REQ_PER_MIN = 15;
const TARGET_WINDOW_MS = 60_000;
const TARGET_MAX_REQ_PER_MIN = 6;
const CACHE_TTL_MS = 5 * 60_000;
const CACHE_MAX_ITEMS = 500;
const MAX_CONCURRENT_SCANS = 8;
const TOKEN_DEDUPE_TTL_MS = 5 * 60_000;

const IP_BUCKET_MAX = 5000;
const TARGET_BUCKET_MAX = 3000;
const ALLOWED_PUBLIC_PORTS = new Set([443, 8443, 853, 465, 993, 995]);
const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const BLOCKED_INTERNAL_SUFFIXES = ['.local', '.internal', '.localhost', '.lan', '.home', '.arpa'];
const IPV4_LITERAL_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const ipBuckets = new Map<string, number[]>();
const targetBuckets = new Map<string, number[]>();
const scanCache = new Map<string, CacheEntry>();
const consumedTurnstileTokens = new Map<string, number>();
let activeScans = 0;

function pruneTimestamps(list: number[], windowMs: number, now: number): number[] {
  return list.filter((ts) => now - ts < windowMs);
}

function evictExpiredOrOldest(buckets: Map<string, number[]>, maxSize: number, windowMs: number, now: number): void {
  if (buckets.size <= maxSize) return;
  for (const [key, list] of buckets.entries()) {
    const active = pruneTimestamps(list, windowMs, now);
    if (active.length === 0) {
      buckets.delete(key);
    }
  }
  while (buckets.size > maxSize) {
    const oldestKey = buckets.keys().next().value;
    if (!oldestKey) break;
    buckets.delete(oldestKey);
  }
}

/**
 * Canonicalizes a public scan target to match Go's SanitizePublicTarget (`hostname:port`).
 * Returns null if the input is syntactically invalid, a raw IP, an internal suffix, or a disallowed port.
 */
export function normalizeTargetKey(raw: string): string | null {
  let cleaned = raw.trim().toLowerCase();
  if (!cleaned || cleaned.length > 260) return null;
  if (cleaned.startsWith('https://')) cleaned = cleaned.slice('https://'.length);
  else if (cleaned.startsWith('http://')) cleaned = cleaned.slice('http://'.length);

  const cutIdx = cleaned.search(/[/?#]/);
  if (cutIdx >= 0) cleaned = cleaned.slice(0, cutIdx);
  if (cleaned.endsWith('.')) cleaned = cleaned.slice(0, -1);

  let host = cleaned;
  let port = 443;
  if (cleaned.includes(':')) {
    const parts = cleaned.split(':');
    if (parts.length !== 2 || !/^\d{1,5}$/.test(parts[1])) return null;
    host = parts[0].endsWith('.') ? parts[0].slice(0, -1) : parts[0];
    port = Number.parseInt(parts[1], 10);
  }

  if (!ALLOWED_PUBLIC_PORTS.has(port)) return null;
  if (!host || host.length > 253) return null;
  if (IPV4_LITERAL_REGEX.test(host)) return null;
  if (!DOMAIN_REGEX.test(host)) return null;
  if (BLOCKED_INTERNAL_SUFFIXES.some((s) => host.endsWith(s))) return null;

  return `${host}:${port}`;
}

export function extractTrustedClientIp(request: Request, fallbackAddress?: string): string {
  const trustCf = process.env.TRUST_CLOUDFLARE_PROXY === 'true';
  if (trustCf) {
    const cfIp = request.headers.get('cf-connecting-ip')?.trim();
    if (cfIp && cfIp.length <= 64) return cfIp;
  }
  return fallbackAddress || 'unknown-client';
}

export function checkPreGateRateLimit(clientIp: string): GateCheckResult {
  const now = Date.now();
  const prev = pruneTimestamps(ipBuckets.get(clientIp) ?? [], IP_WINDOW_MS, now);
  if (prev.length >= IP_MAX_REQ_PER_MIN) {
    ipBuckets.set(clientIp, prev);
    return {
      ok: false,
      status: 429,
      error: 'Too many scan requests from this IP. Please wait before retrying.',
      retryAfterSec: 15,
      clientIp,
    };
  }
  prev.push(now);
  // Refresh insertion order for bounded oldest eviction
  ipBuckets.delete(clientIp);
  ipBuckets.set(clientIp, prev);
  evictExpiredOrOldest(ipBuckets, IP_BUCKET_MAX, IP_WINDOW_MS, now);
  return { ok: true, clientIp };
}

export function checkTargetRateLimit(normalizedHost: string, clientIp: string): GateCheckResult {
  const now = Date.now();
  const prev = pruneTimestamps(targetBuckets.get(normalizedHost) ?? [], TARGET_WINDOW_MS, now);
  if (prev.length >= TARGET_MAX_REQ_PER_MIN) {
    targetBuckets.set(normalizedHost, prev);
    return {
      ok: false,
      status: 429,
      error: 'This target domain was probed repeatedly within the last minute. Please try again shortly.',
      retryAfterSec: 20,
      clientIp,
    };
  }
  prev.push(now);
  targetBuckets.delete(normalizedHost);
  targetBuckets.set(normalizedHost, prev);
  evictExpiredOrOldest(targetBuckets, TARGET_BUCKET_MAX, TARGET_WINDOW_MS, now);
  return { ok: true, clientIp };
}

export function getCachedScan(cacheKey: string): { payload: unknown; ttlRemainingSec: number } | null {
  const entry = scanCache.get(cacheKey);
  if (!entry) return null;
  const now = Date.now();
  if (entry.expiresAt <= now) {
    scanCache.delete(cacheKey);
    return null;
  }
  return {
    payload: entry.payload,
    ttlRemainingSec: Math.max(1, Math.ceil((entry.expiresAt - now) / 1000)),
  };
}

export function setCachedScan(cacheKey: string, payload: unknown): void {
  if (scanCache.size >= CACHE_MAX_ITEMS) {
    const oldestKey = scanCache.keys().next().value;
    if (oldestKey) scanCache.delete(oldestKey);
  }
  scanCache.set(cacheKey, {
    expiresAt: Date.now() + CACHE_TTL_MS,
    payload,
  });
}

export function acquireScanSlot(): boolean {
  if (activeScans >= MAX_CONCURRENT_SCANS) {
    return false;
  }
  activeScans++;
  return true;
}

export function releaseScanSlot(): void {
  if (activeScans > 0) activeScans--;
}

export function isTurnstileEnforced(): boolean {
  if (process.env.NODE_ENV === 'production') return true;
  return Boolean(process.env.TURNSTILE_SECRET_KEY && process.env.TURNSTILE_SECRET_KEY.trim().length > 0);
}

export function getTurnstileSiteKey(): string {
  return process.env.TURNSTILE_SITE_KEY?.trim() || '';
}

export async function verifyTurnstileToken(token: string | undefined, clientIp: string): Promise<{ ok: boolean; error?: string }> {
  const isProd = process.env.NODE_ENV === 'production';
  const secret = process.env.TURNSTILE_SECRET_KEY?.trim() || '';
  const siteKey = process.env.TURNSTILE_SITE_KEY?.trim() || '';
  const expectedHost = process.env.TURNSTILE_EXPECTED_HOSTNAME?.trim().toLowerCase() || '';

  if (isProd) {
    // Production MUST fail closed unless all Turnstile parameters are configured (no env bypass flag)
    if (!secret || !siteKey || !expectedHost) {
      return {
        ok: false,
        error: 'Server Turnstile configuration is incomplete (TURNSTILE_SECRET_KEY, TURNSTILE_SITE_KEY, and TURNSTILE_EXPECTED_HOSTNAME are required in production).',
      };
    }
  } else if (!secret) {
    // Non-production local development fallback when Turnstile keys are not set
    return { ok: true };
  }

  if (!token || typeof token !== 'string' || token.length < 10 || token.length > 4096) {
    return { ok: false, error: 'Human verification (Turnstile) token is required.' };
  }

  // Atomic short-lived SHA-256 digest deduplication to prevent concurrent token replay
  const now = Date.now();
  if (consumedTurnstileTokens.size > 4000) {
    for (const [k, exp] of consumedTurnstileTokens.entries()) {
      if (exp <= now) consumedTurnstileTokens.delete(k);
    }
    while (consumedTurnstileTokens.size > 4000) {
      const oldest = consumedTurnstileTokens.keys().next().value;
      if (!oldest) break;
      consumedTurnstileTokens.delete(oldest);
    }
  }
  const digest = createHash('sha256').update(token).digest('hex');
  const existingExp = consumedTurnstileTokens.get(digest);
  if (existingExp && existingExp > now) {
    return { ok: false, error: 'Turnstile token has already been used. Please re-verify.' };
  }
  // Reserve atomically before awaiting network siteverify
  consumedTurnstileTokens.set(digest, now + TOKEN_DEDUPE_TTL_MS);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const form = new URLSearchParams();
    form.set('secret', secret);
    form.set('response', token);
    if (clientIp && clientIp !== 'unknown-client') {
      form.set('remoteip', clientIp);
    }

    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: form,
      signal: controller.signal,
    });
    if (!res.ok) {
      return { ok: false, error: 'Turnstile verification service error. Please retry.' };
    }
    const data = (await res.json()) as {
      success?: boolean;
      hostname?: string;
      action?: string;
    };
    if (!data.success) {
      return { ok: false, error: 'Turnstile verification failed. Please retry.' };
    }

    if (expectedHost && data.hostname?.toLowerCase() !== expectedHost) {
      return { ok: false, error: 'Turnstile hostname mismatch.' };
    }

    return { ok: true };
  } catch {
    return { ok: false, error: 'Turnstile verification timed out. Please retry.' };
  } finally {
    clearTimeout(timer);
  }
}
