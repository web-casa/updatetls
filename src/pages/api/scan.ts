import type { APIRoute } from 'astro';
import {
  acquireScanSlot,
  checkPreGateRateLimit,
  checkTargetRateLimit,
  clearInFlightScan,
  extractTrustedClientIp,
  getCachedScan,
  getInFlightScan,
  isPublicScannerEnabled,
  normalizeScanTarget,
  releaseScanSlot,
  setCachedScan,
  setInFlightScan,
  verifyTurnstileToken,
} from '../../lib/scanGate';
import { GoScanError, runGoUnifiedScan } from '../../lib/goBridge';

const MAX_REQUEST_BODY_BYTES = 8192;
const BODY_READ_TIMEOUT_MS = 5000;

const NO_STORE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store, no-cache, must-revalidate',
};

async function readBoundedText(request: Request, maxBytes: number): Promise<{ ok: true; text: string } | { ok: false; status: 400 | 408 | 413; error: string }> {
  const clHeader = request.headers.get('content-length');
  if (clHeader !== null) {
    const declared = Number.parseInt(clHeader, 10);
    if (!Number.isNaN(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: 'Request payload too large.' };
    }
  }

  if (!request.body) {
    return { ok: false, status: 400, error: 'Empty request body.' };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let timedOut = false;
  const deadlineTimer = setTimeout(() => {
    timedOut = true;
    void reader.cancel().catch(() => {});
  }, BODY_READ_TIMEOUT_MS);

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (timedOut) {
        return { ok: false, status: 408, error: 'Request body read timed out.' };
      }
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413, error: 'Request payload too large.' };
        }
        chunks.push(value);
      }
    }
  } catch {
    if (timedOut) {
      return { ok: false, status: 408, error: 'Request body read timed out.' };
    }
    return { ok: false, status: 400, error: 'Failed to read request body.' };
  } finally {
    clearTimeout(deadlineTimer);
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, text: new TextDecoder('utf-8', { fatal: false }).decode(merged) };
}

// Close legacy uncontrolled GET scan endpoint (Codex P0-2)
export const GET: APIRoute = async () => {
  return new Response(
    JSON.stringify({
      error: 'GET /api/scan is disabled for abuse protection. Use POST /api/scan with JSON body {"host":"example.com"}.',
    }),
    {
      status: 405,
      headers: {
        ...NO_STORE_HEADERS,
        Allow: 'POST',
      },
    }
  );
};

export const POST: APIRoute = async ({ request, clientAddress }) => {
  // 0. Explicit fail-closed production gate: public scanning stays disabled until operator sets ENABLE_PUBLIC_SCANNER=true
  if (!isPublicScannerEnabled()) {
    return new Response(
      JSON.stringify({
        error:
          'Public online scanner is disabled on this instance (ENABLE_PUBLIC_SCANNER!=true). Configure network egress isolation and Cloudflare Turnstile, or run `updatetls scan` / `updatetls probe` locally.',
      }),
      { status: 503, headers: NO_STORE_HEADERS }
    );
  }

  const clientIp = extractTrustedClientIp(request, clientAddress);

  // 1. Cheap pre-gate IP sliding-window rate limit (before DNS / Turnstile)
  const ipGate = checkPreGateRateLimit(clientIp);
  if (!ipGate.ok) {
    return new Response(JSON.stringify({ error: ipGate.error }), {
      status: ipGate.status ?? 429,
      headers: {
        ...NO_STORE_HEADERS,
        ...(ipGate.retryAfterSec ? { 'Retry-After': String(ipGate.retryAfterSec) } : {}),
      },
    });
  }

  // 2. Enforce strict Content-Type media type & streaming body cap <= 2KB
  const rawContentType = request.headers.get('content-type') ?? '';
  const mediaType = rawContentType.split(';')[0]?.trim().toLowerCase() ?? '';
  if (mediaType !== 'application/json') {
    return new Response(JSON.stringify({ error: 'Content-Type must be application/json.' }), {
      status: 415,
      headers: NO_STORE_HEADERS,
    });
  }

  const bodyRead = await readBoundedText(request, MAX_REQUEST_BODY_BYTES);
  if (!bodyRead.ok) {
    return new Response(JSON.stringify({ error: bodyRead.error }), {
      status: bodyRead.status,
      headers: NO_STORE_HEADERS,
    });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(bodyRead.text);
  } catch {
    return new Response(JSON.stringify({ error: 'Malformed JSON body.' }), {
      status: 400,
      headers: NO_STORE_HEADERS,
    });
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return new Response(JSON.stringify({ error: 'JSON body must be an object containing "host".' }), {
      status: 400,
      headers: NO_STORE_HEADERS,
    });
  }

  const body = parsed as { host?: unknown; protocol?: unknown; turnstileToken?: unknown };
  if (typeof body.host !== 'string' || body.host.trim().length === 0 || body.host.length > 260) {
    return new Response(JSON.stringify({ error: 'Field "host" must be a non-empty domain string.' }), {
      status: 400,
      headers: NO_STORE_HEADERS,
    });
  }

  let rawProtocol: string | undefined;
  if (body.protocol !== undefined && body.protocol !== null && body.protocol !== '') {
    if (typeof body.protocol !== 'string' || body.protocol.length > 32) {
      return new Response(JSON.stringify({ error: 'Field "protocol" must be a supported protocol string.' }), {
        status: 400,
        headers: NO_STORE_HEADERS,
      });
    }
    rawProtocol = body.protocol;
  }

  const target = normalizeScanTarget(body.host, rawProtocol);
  if (!target) {
    return new Response(
      JSON.stringify({
        error:
          'Invalid public target or protocol/port combination. Allowed protocols/ports: https (443, 8443), dot/doq (853), smtps (465), smtp-starttls (587), imaps (993), imap-starttls (143), pop3s (995). Raw IPs and internal domains are rejected.',
      }),
      { status: 400, headers: NO_STORE_HEADERS }
    );
  }

  // 3. Turnstile server-side validation + atomic token dedupe
  const tsCheck = await verifyTurnstileToken(
    typeof body.turnstileToken === 'string' ? body.turnstileToken : undefined,
    clientIp
  );
  if (!tsCheck.ok) {
    return new Response(JSON.stringify({ error: tsCheck.error }), {
      status: 403,
      headers: NO_STORE_HEADERS,
    });
  }

  // 4. Check short 5-minute result cache using protocol-isolated key (`v2:${protocol}:${host}:${port}`)
  const cached = getCachedScan(target.cacheKey);
  if (cached) {
    return new Response(
      JSON.stringify({
        ...(cached.payload as Record<string, unknown>),
        cached: true,
        cacheTtlRemainingSec: cached.ttlRemainingSec,
      }),
      { status: 200, headers: NO_STORE_HEADERS }
    );
  }

  // 5. Per-target rate limit aggregated on canonical `hostname:port` across protocols (Codex P1-8)
  const targetGate = checkTargetRateLimit(target.rateLimitKey, clientIp);
  if (!targetGate.ok) {
    return new Response(JSON.stringify({ error: targetGate.error }), {
      status: targetGate.status ?? 429,
      headers: {
        ...NO_STORE_HEADERS,
        ...(targetGate.retryAfterSec ? { 'Retry-After': String(targetGate.retryAfterSec) } : {}),
      },
    });
  }

  // 6. Singleflight coalescing for identical in-flight targets (prevents cache-stampede slot exhaustion)
  const inFlight = getInFlightScan(target.cacheKey);
  if (inFlight) {
    try {
      const result = await inFlight;
      return new Response(JSON.stringify({ ...result, cached: true }), {
        status: 200,
        headers: NO_STORE_HEADERS,
      });
    } catch (err) {
      if (err instanceof GoScanError) {
        return new Response(JSON.stringify({ error: err.publicMessage }), {
          status: err.status,
          headers: NO_STORE_HEADERS,
        });
      }
      return new Response(JSON.stringify({ error: 'TLS observation failed.' }), {
        status: 502,
        headers: NO_STORE_HEADERS,
      });
    }
  }

  // 7. Bounded global concurrency slot (fail fast 503 when saturated)
  if (!acquireScanSlot()) {
    return new Response(
      JSON.stringify({ error: 'Probe engine is currently at capacity. Please retry in a few seconds.' }),
      {
        status: 503,
        headers: {
          ...NO_STORE_HEADERS,
          'Retry-After': '5',
        },
      }
    );
  }

  const probePromise = runGoUnifiedScan(target.hostPort, undefined, {
    protocol: target.protocol,
    isDefaultProtocol: target.isDefaultProtocol,
  });
  setInFlightScan(target.cacheKey, probePromise);

  try {
    const result = await probePromise;
    // Never cache partial/budget-exhausted observations for 5 minutes (Codex P1-1)
    if (result.budgetExhausted !== true) {
      setCachedScan(target.cacheKey, result);
    }
    return new Response(JSON.stringify({ ...result, cached: false }), {
      status: 200,
      headers: NO_STORE_HEADERS,
    });
  } catch (err) {
    if (err instanceof GoScanError) {
      return new Response(JSON.stringify({ error: err.publicMessage }), {
        status: err.status,
        headers: NO_STORE_HEADERS,
      });
    }
    return new Response(JSON.stringify({ error: 'TLS observation failed.' }), {
      status: 502,
      headers: NO_STORE_HEADERS,
    });
  } finally {
    clearInFlightScan(target.cacheKey, probePromise);
    releaseScanSlot();
  }
};
