import { defineMiddleware } from 'astro:middleware';
import { normalizeSiteBase } from './i18n/config';

export const onRequest = defineMiddleware(async ({ url, site }, next) => {
  const response = await next();

  response.headers.set('X-Content-Type-Options', 'nosniff');
  response.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

  // Strict CSP: self-hosted Matomo analytics only; zero inline executable scripts (all page scripts bundled as external modules + JSON data islands)
  const csp = [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval' https://challenges.cloudflare.com https://analytics.hicyou.de",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self' data:",
    "img-src 'self' data: https://analytics.hicyou.de",
    "connect-src 'self' https://challenges.cloudflare.com https://analytics.hicyou.de",
    "frame-src https://challenges.cloudflare.com",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');
  // Only set default site CSP when the route has not already specified a stricter policy (e.g. sandboxed SVG badge)
  if (!response.headers.has('Content-Security-Policy')) {
    response.headers.set('Content-Security-Policy', csp);
  }

  // Prevent duplicate search indexing of plain-Markdown AI twins while keeping them open for AI agents
  if (
    response.status >= 200 &&
    response.status < 300 &&
    (url.pathname.startsWith('/en/docs/') || url.pathname.startsWith('/zh/docs/')) &&
    url.pathname.endsWith('.md')
  ) {
    const canonicalBase = normalizeSiteBase(site, url.origin);
    const htmlCanonical = `${canonicalBase}${url.pathname.slice(0, -3)}/`;
    response.headers.set('X-Robots-Tag', 'noindex, follow');
    response.headers.set('Link', `<${htmlCanonical}>; rel="canonical"`);
  }

  // Explicit CDN caching rules: never cache /api/scan or error pages; default /api/v1/* to no-store unless route opts in
  if (url.pathname === '/api/scan' || url.pathname.startsWith('/api/scan/')) {
    response.headers.set('Cache-Control', 'no-store, no-cache, must-revalidate');
  } else if (response.status >= 400) {
    response.headers.set('Cache-Control', 'no-store');
  } else if (url.pathname.startsWith('/api/v1/') && !response.headers.has('Cache-Control')) {
    response.headers.set('Cache-Control', 'no-store');
  } else if ((url.pathname.startsWith('/en/') || url.pathname.startsWith('/zh/')) && !response.headers.has('Cache-Control')) {
    response.headers.set('Cache-Control', 'public, max-age=0, s-maxage=3600, stale-while-revalidate=86400');
  }

  return response;
});
