import type { APIRoute } from 'astro';
import { evaluateVersion } from '../../../lib/versionEvaluator';

const ALLOWED_PARAMS = new Set(['product', 'version', 'distro', 'ecosystem']);
const VALID_ECOSYSTEMS = new Set(['', 'dpkg', 'rpm', 'apk', 'cargo', 'gomod', 'npm', 'pypi']);
const SAFE_TOKEN = /^[a-zA-Z0-9._:+~/@ -]{0,128}$/;

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      // Codex P1-8: prevent CDN cache-key mismatch & unbounded cardinality caching
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

export const GET: APIRoute = ({ url }) => {
  const seenKeys = new Set<string>();
  for (const [k, v] of url.searchParams.entries()) {
    if (!ALLOWED_PARAMS.has(k)) {
      return jsonResponse({ error: `Unknown query parameter "${k}" (allowed: product, version, distro, ecosystem)` }, 400);
    }
    if (seenKeys.has(k)) {
      return jsonResponse({ error: `Duplicate query parameter "${k}"` }, 400);
    }
    seenKeys.add(k);
    if (v.length > 128 || !SAFE_TOKEN.test(v)) {
      return jsonResponse({ error: `Invalid or oversized value for "${k}"` }, 400);
    }
  }

  const product = (url.searchParams.get('product') ?? '').trim();
  const version = (url.searchParams.get('version') ?? '').trim();
  const distro = (url.searchParams.get('distro') ?? '').trim();
  const ecosystem = (url.searchParams.get('ecosystem') ?? '').trim().toLowerCase();

  if (!product) {
    return jsonResponse({ error: 'Missing required query parameter: product' }, 400);
  }
  if (!VALID_ECOSYSTEMS.has(ecosystem)) {
    return jsonResponse({ error: 'Invalid ecosystem (allowed: dpkg, rpm, apk, cargo, gomod, npm, pypi)' }, 400);
  }

  const verdict = evaluateVersion({ product, version, distro, ecosystem });
  if (!verdict.matched) {
    return jsonResponse(verdict, 404);
  }
  return jsonResponse(verdict, 200);
};
