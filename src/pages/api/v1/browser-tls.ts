import type { APIRoute } from 'astro';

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

export const GET: APIRoute = async ({ request }) => {
  const trustEdge = process.env.TRUST_TLS_EDGE_HEADERS === 'true';
  const ua = cleanHeader(request.headers.get('user-agent'), 240);

  let evidenceState: 'verified_edge_header' | 'unverified_proxy_missing' = 'unverified_proxy_missing';
  let tlsVersion = '';
  let negotiatedGroup = '';
  let cipherSuite = '';
  let httpProtocol = '';
  let proxySource = '';

  if (trustEdge) {
    tlsVersion = cleanHeader(
      request.headers.get('x-updatetls-tls-version') || request.headers.get('x-cf-tls-version')
    );
    negotiatedGroup = cleanHeader(
      request.headers.get('x-updatetls-tls-curve') || request.headers.get('x-cf-tls-curve')
    );
    cipherSuite = cleanHeader(
      request.headers.get('x-updatetls-tls-cipher') || request.headers.get('x-cf-tls-cipher')
    );
    httpProtocol = cleanHeader(
      request.headers.get('x-updatetls-http-protocol') || request.headers.get('x-cf-http-protocol')
    );
    if (negotiatedGroup || tlsVersion) {
      evidenceState = 'verified_edge_header';
      proxySource = request.headers.get('x-updatetls-tls-curve')
        ? 'Nginx/Caddy Trusted Proxy Header'
        : 'Cloudflare Edge Trusted Header';
    }
  }

  const pqcNegotiated = evidenceState === 'verified_edge_header' && isHybridGroup(negotiatedGroup);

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
        honestNote:
          evidenceState === 'verified_edge_header'
            ? 'Observed from trusted TLS-terminating reverse proxy metadata for this exact HTTP request.'
            : 'This Node/Astro server did not receive trusted TLS termination metadata (TRUST_TLS_EDGE_HEADERS!=true or plain HTTP dev). User-Agent alone CANNOT prove live PQC negotiation.',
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
