import { createHash, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';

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
const TARGET_PER_IP_MAX_REQ_PER_MIN = 6;
const TARGET_GLOBAL_MAX_REQ_PER_MIN = 30;
const CACHE_TTL_MS = 5 * 60_000;
const CACHE_MAX_ITEMS = 500;
const MAX_CONCURRENT_SCANS = 8;
const TOKEN_DEDUPE_TTL_MS = 5 * 60_000;

export type PublicScanProtocol =
  | 'https'
  | 'dot'
  | 'doq'
  | 'smtps'
  | 'smtp-starttls'
  | 'imaps'
  | 'imap-starttls'
  | 'pop3s';

export interface NormalizedScanTarget {
  host: string;
  port: number;
  hostPort: string;
  protocol: PublicScanProtocol;
  cacheKey: string;
  rateLimitKey: string;
  isDefaultProtocol: boolean;
}

const PORT_DEFAULT_PROTOCOL: Record<number, PublicScanProtocol> = {
  443: 'https',
  8443: 'https',
  853: 'dot',
  465: 'smtps',
  587: 'smtp-starttls',
  993: 'imaps',
  143: 'imap-starttls',
  995: 'pop3s',
};

const PUBLIC_PROTOCOL_SPECS: Record<PublicScanProtocol, { defaultPort: number; allowedPorts: Set<number> }> = {
  https: { defaultPort: 443, allowedPorts: new Set([443, 8443]) },
  dot: { defaultPort: 853, allowedPorts: new Set([853]) },
  doq: { defaultPort: 853, allowedPorts: new Set([853]) },
  smtps: { defaultPort: 465, allowedPorts: new Set([465]) },
  'smtp-starttls': { defaultPort: 587, allowedPorts: new Set([587]) },
  imaps: { defaultPort: 993, allowedPorts: new Set([993]) },
  'imap-starttls': { defaultPort: 143, allowedPorts: new Set([143]) },
  pop3s: { defaultPort: 995, allowedPorts: new Set([995]) },
};

const IP_BUCKET_MAX = 5000;
const TARGET_BUCKET_MAX = 3000;
const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const BLOCKED_INTERNAL_SUFFIXES = ['.local', '.internal', '.localhost', '.lan', '.home', '.arpa'];
const IPV4_LITERAL_REGEX = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const CF_RAY_REGEX = /^[0-9a-f]{16,32}-[A-Z]{3}$/i;

const ipBuckets = new Map<string, number[]>();
const targetBuckets = new Map<string, number[]>();
const globalTargetBuckets = new Map<string, number[]>();
const scanCache = new Map<string, CacheEntry>();
const inFlightScans = new Map<string, Promise<Record<string, unknown>>>();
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
 * Canonicalizes a public scan target + optional protocol to match Go's SanitizePublicTargetWithProtocol.
 * Cache key isolates protocol (`v2:${protocol}:${host}:${port}`), while rate-limit key aggregates on
 * `${host}:${port}` so switching dot/doq cannot bypass per-target rate limits (Codex P1-8).
 */
export function normalizeScanTarget(raw: string, rawProtocol?: string): NormalizedScanTarget | null {
  let cleaned = raw.trim().toLowerCase();
  if (!cleaned || cleaned.length > 260) return null;
  if (cleaned.startsWith('https://')) cleaned = cleaned.slice('https://'.length);
  else if (cleaned.startsWith('http://')) cleaned = cleaned.slice('http://'.length);

  const cutIdx = cleaned.search(/[/?#]/);
  if (cutIdx >= 0) cleaned = cleaned.slice(0, cutIdx);
  if (cleaned.endsWith('.')) cleaned = cleaned.slice(0, -1);

  let host = cleaned;
  let port = 443;
  let hasExplicitPort = false;
  if (cleaned.includes(':')) {
    const parts = cleaned.split(':');
    if (parts.length !== 2 || !/^\d{1,5}$/.test(parts[1])) return null;
    host = parts[0].endsWith('.') ? parts[0].slice(0, -1) : parts[0];
    port = Number.parseInt(parts[1], 10);
    hasExplicitPort = true;
  }

  let protocol: PublicScanProtocol;
  const trimmedProto = (rawProtocol ?? '').trim().toLowerCase();
  if (trimmedProto.length > 0) {
    if (!Object.prototype.hasOwnProperty.call(PUBLIC_PROTOCOL_SPECS, trimmedProto)) {
      return null;
    }
    protocol = trimmedProto as PublicScanProtocol;
    const spec = PUBLIC_PROTOCOL_SPECS[protocol];
    if (!hasExplicitPort) {
      port = spec.defaultPort;
    } else if (!spec.allowedPorts.has(port)) {
      return null;
    }
  } else {
    const inferred = PORT_DEFAULT_PROTOCOL[port];
    if (!inferred) return null;
    protocol = inferred;
  }

  if (!host || host.length > 253) return null;
  if (IPV4_LITERAL_REGEX.test(host)) return null;
  if (!DOMAIN_REGEX.test(host)) return null;
  // Reject non-standard IPv4 encodings (127.1, 0177.0.0.1, 0x7f.0.0.1, 169.254.43518):
  // valid public DNS TLDs are never purely numeric or hex literals.
  const tld = host.slice(host.lastIndexOf('.') + 1);
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) return null;
  if (BLOCKED_INTERNAL_SUFFIXES.some((s) => host.endsWith(s))) return null;

  const hostPort = `${host}:${port}`;
  return {
    host,
    port,
    hostPort,
    protocol,
    cacheKey: `v2:${protocol}:${hostPort}`,
    rateLimitKey: hostPort,
    isDefaultProtocol: PORT_DEFAULT_PROTOCOL[port] === protocol,
  };
}

/**
 * Canonicalizes a public scan target to match Go's SanitizePublicTarget (`hostname:port`).
 * Returns null if the input is syntactically invalid, a raw IP, an internal suffix, or a disallowed port.
 */
export function normalizeTargetKey(raw: string): string | null {
  return normalizeScanTarget(raw)?.hostPort ?? null;
}

function normalizePeerIp(raw?: string): string {
  if (!raw) return '';
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice('::ffff:'.length);
  }
  return trimmed;
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (!ip) return false;
  if (ip === '::1' || ip === '127.0.0.1') return true;
  if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number.parseInt(ip.split('.')[1] || '', 10);
    if (second >= 16 && second <= 31) return true;
  }
  if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  return false;
}

function matchesOriginAuthHeader(request: Request): boolean {
  const configured = process.env.ORIGIN_AUTH_HEADER?.trim();
  if (!configured) return true;
  const colon = configured.indexOf(':');
  if (colon <= 0) return false;
  const headerName = configured.slice(0, colon).trim();
  const expectedVal = configured.slice(colon + 1).trim();
  const actualVal = request.headers.get(headerName)?.trim() ?? '';
  if (!expectedVal || actualVal.length !== expectedVal.length) return false;
  return timingSafeEqual(Buffer.from(actualVal), Buffer.from(expectedVal));
}

/**
 * Verifies that proxy-forwarded headers originate from a trusted local/private reverse proxy peer
 * (loopback, RFC1918/Docker private CIDR, or explicit TRUSTED_PROXY_CIDRS) and optional ORIGIN_AUTH_HEADER.
 */
export function isTrustedProxyPeer(request: Request, fallbackAddress?: string): boolean {
  if (!matchesOriginAuthHeader(request)) {
    return false;
  }
  const peer = normalizePeerIp(fallbackAddress);
  if (!peer) {
    // When running behind adapters that omit socket address in unit tests, require explicit opt-in via env
    return process.env.TRUST_PROXY_WITHOUT_SOCKET_ADDR === 'true';
  }
  if (isPrivateOrLoopbackIp(peer)) {
    return true;
  }
  const extra = process.env.TRUSTED_PROXY_CIDRS?.trim();
  if (extra) {
    for (const entry of extra.split(',')) {
      const token = normalizePeerIp(entry);
      if (!token) continue;
      if (token === peer) return true;
      if (token.endsWith('.') && peer.startsWith(token)) return true;
    }
  }
  return false;
}

export function extractTrustedClientIp(request: Request, fallbackAddress?: string): string {
  const trustCf = process.env.TRUST_CLOUDFLARE_PROXY === 'true';
  if (trustCf && isTrustedProxyPeer(request, fallbackAddress)) {
    const cfRay = request.headers.get('cf-ray')?.trim() ?? '';
    const cfIp = request.headers.get('cf-connecting-ip')?.trim();
    // Require trusted proxy peer + valid Cloudflare Ray ID header + syntactically valid IP literal
    if (cfIp && cfIp.length <= 64 && isIP(cfIp) !== 0 && CF_RAY_REGEX.test(cfRay)) {
      return cfIp;
    }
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
  const perIpKey = `${clientIp}|${normalizedHost}`;
  const prevIp = pruneTimestamps(targetBuckets.get(perIpKey) ?? [], TARGET_WINDOW_MS, now);
  if (prevIp.length >= TARGET_PER_IP_MAX_REQ_PER_MIN) {
    targetBuckets.set(perIpKey, prevIp);
    return {
      ok: false,
      status: 429,
      error: 'You probed this target domain repeatedly within the last minute. Please try again shortly.',
      retryAfterSec: 20,
      clientIp,
    };
  }
  const prevGlobal = pruneTimestamps(globalTargetBuckets.get(normalizedHost) ?? [], TARGET_WINDOW_MS, now);
  if (prevGlobal.length >= TARGET_GLOBAL_MAX_REQ_PER_MIN) {
    globalTargetBuckets.set(normalizedHost, prevGlobal);
    return {
      ok: false,
      status: 429,
      error: 'This target domain is temporarily rate-limited across probes. Please try again shortly.',
      retryAfterSec: 20,
      clientIp,
    };
  }
  prevIp.push(now);
  targetBuckets.delete(perIpKey);
  targetBuckets.set(perIpKey, prevIp);
  evictExpiredOrOldest(targetBuckets, TARGET_BUCKET_MAX, TARGET_WINDOW_MS, now);

  prevGlobal.push(now);
  globalTargetBuckets.delete(normalizedHost);
  globalTargetBuckets.set(normalizedHost, prevGlobal);
  evictExpiredOrOldest(globalTargetBuckets, TARGET_BUCKET_MAX, TARGET_WINDOW_MS, now);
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
  const now = Date.now();
  scanCache.delete(cacheKey);
  if (scanCache.size >= CACHE_MAX_ITEMS) {
    for (const [k, v] of scanCache.entries()) {
      if (v.expiresAt <= now) scanCache.delete(k);
    }
  }
  while (scanCache.size >= CACHE_MAX_ITEMS) {
    const oldestKey = scanCache.keys().next().value;
    if (!oldestKey) break;
    scanCache.delete(oldestKey);
  }
  scanCache.set(cacheKey, {
    expiresAt: now + CACHE_TTL_MS,
    payload,
  });
}

export function getInFlightScan(cacheKey: string): Promise<Record<string, unknown>> | undefined {
  return inFlightScans.get(cacheKey);
}

export function setInFlightScan(cacheKey: string, promise: Promise<Record<string, unknown>>): void {
  inFlightScans.set(cacheKey, promise);
}

export function clearInFlightScan(cacheKey: string, promise: Promise<Record<string, unknown>>): void {
  if (inFlightScans.get(cacheKey) === promise) {
    inFlightScans.delete(cacheKey);
  }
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

export function isPublicScannerEnabled(): boolean {
  const flag = process.env.ENABLE_PUBLIC_SCANNER?.trim().toLowerCase();
  if (flag === 'false' || flag === '0') return false;
  if (flag === 'true' || flag === '1') return true;
  // Fail-closed in production (or any non-development NODE_ENV) unless ENABLE_PUBLIC_SCANNER=true is explicitly opted in.
  return process.env.NODE_ENV === 'development';
}

export function isTurnstileEnforced(): boolean {
  // Explicit allowlist: ONLY NODE_ENV === 'development' without secret key bypasses Turnstile (Pi P1-2)
  if (process.env.NODE_ENV === 'development' && !process.env.TURNSTILE_SECRET_KEY?.trim()) {
    return false;
  }
  return true;
}

export function getTurnstileSiteKey(): string {
  return process.env.TURNSTILE_SITE_KEY?.trim() || '';
}

export async function verifyTurnstileToken(token: string | undefined, clientIp: string): Promise<{ ok: boolean; error?: string }> {
  const isDev = process.env.NODE_ENV === 'development';
  const secret = process.env.TURNSTILE_SECRET_KEY?.trim() || '';
  const siteKey = process.env.TURNSTILE_SITE_KEY?.trim() || '';
  const expectedHost = process.env.TURNSTILE_EXPECTED_HOSTNAME?.trim().toLowerCase() || '';

  if (isDev && !secret) {
    return { ok: true };
  }

  if (!secret || !siteKey || !expectedHost) {
    console.error('[updatetls] Server Turnstile configuration is incomplete.');
    return {
      ok: false,
      error: 'Human verification service is temporarily unavailable.',
    };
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
      consumedTurnstileTokens.delete(digest);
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
    if (data.action && data.action !== 'scan') {
      return { ok: false, error: 'Turnstile action mismatch.' };
    }

    return { ok: true };
  } catch {
    consumedTurnstileTokens.delete(digest);
    return { ok: false, error: 'Turnstile verification timed out. Please retry.' };
  } finally {
    clearTimeout(timer);
  }
}
