import type { APIRoute } from 'astro';
import { validateQueryParams } from '../../../lib/apiQueryGuard';
import { isTrustedProxyPeer } from '../../../lib/scanGate';

const ALLOWED_PARAMS = new Set<string>();

// Inspects TLS negotiation metadata forwarded ONLY by an explicitly trusted edge/reverse proxy.
// Never trusts spoofable client headers unless TRUST_TLS_EDGE_HEADERS=true is set on the server.
function cleanHeader(v: string | null, max = 96): string {
  if (!v) return '';
  return v.trim().replace(/[^\x20-\x7e]/g, '').slice(0, max);
}

function isHybridGroup(group: string): boolean {
  const u = group.toUpperCase();
  return u.includes('MLKEM') || u.includes('ML-KEM') || u.includes('KYBER') || u === '0X11EC' || u === '4588';
}

export const GET: APIRoute = async ({ request, url, clientAddress }) => {
  const queryErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS);
  if (queryErr) {
    return new Response(JSON.stringify({ error: queryErr.error, code: queryErr.code }), {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }
  const trustEdge = process.env.TRUST_TLS_EDGE_HEADERS === 'true' && isTrustedProxyPeer(request, clientAddress);
  // Lock to a single trusted header source (default: "updatetls" for Nginx/Caddy; set TRUST_TLS_EDGE_SOURCE=cloudflare for CF Worker/Edge)
  // so an un-overwritten fallback header from another namespace can never be spoofed (Codex P1-1).
  const trustSource = (process.env.TRUST_TLS_EDGE_SOURCE || 'updatetls').toLowerCase();
  const ua = cleanHeader(request.headers.get('user-agent'), 240);

  let evidenceState: 'verified_edge_header' | 'verified_tls_curve_missing' | 'unverified_proxy_missing' = 'unverified_proxy_missing';
  let tlsVersion = '';
  let negotiatedGroup = '';
  let cipherSuite = '';
  let httpProtocol = '';
  let proxySource = '';

  if (trustEdge) {
    if (trustSource === 'cloudflare') {
      tlsVersion = cleanHeader(request.headers.get('x-cf-tls-version'));
      negotiatedGroup = cleanHeader(request.headers.get('x-cf-tls-curve'));
      cipherSuite = cleanHeader(request.headers.get('x-cf-tls-cipher'));
      httpProtocol = cleanHeader(request.headers.get('x-cf-http-protocol'));
      proxySource = 'Cloudflare Edge Trusted Header';
    } else {
      tlsVersion = cleanHeader(request.headers.get('x-updatetls-tls-version'));
      negotiatedGroup = cleanHeader(request.headers.get('x-updatetls-tls-curve'));
      cipherSuite = cleanHeader(request.headers.get('x-updatetls-tls-cipher'));
      httpProtocol = cleanHeader(request.headers.get('x-updatetls-http-protocol'));
      proxySource = 'Nginx/Caddy Trusted Proxy Header';
    }
    if (negotiatedGroup) {
      evidenceState = 'verified_edge_header';
    } else if (tlsVersion) {
      // Never classify missing curve as classical TLS (Codex P2-1)
      evidenceState = 'verified_tls_curve_missing';
    } else {
      proxySource = '';
    }
  }

  const pqcNegotiated = evidenceState === 'verified_edge_header' && isHybridGroup(negotiatedGroup);

  const honestNote =
    evidenceState === 'verified_edge_header'
      ? 'Observed from the configured single trusted TLS-terminating reverse proxy header set for this exact HTTP request.'
      : evidenceState === 'verified_tls_curve_missing'
        ? 'Trusted proxy forwarded TLS protocol version, but did NOT forward a negotiated key-exchange curve ($ssl_curve empty). Key exchange status is UNKNOWN (never assumed classical).'
        : 'This Node/Astro server did not receive trusted TLS termination metadata (TRUST_TLS_EDGE_HEADERS!=true or plain HTTP dev). User-Agent alone CANNOT prove live PQC negotiation.';

  return new Response(
    JSON.stringify(
      {
        schema: 'updatetls.browser-tls.v1',
        observedAt: new Date().toISOString(),
        evidenceState,
        pqcNegotiated,
        proxySource: proxySource || 'none',
        negotiated: {
          tlsVersion: tlsVersion || 'unknown',
          keyExchangeGroup: negotiatedGroup || 'unknown',
          cipherSuite: cipherSuite || 'unknown',
          httpProtocol: httpProtocol || 'unknown',
        },
        userAgentObserved: ua,
        honestNote,
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    }
  );
};
