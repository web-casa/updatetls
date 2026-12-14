import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handler as ssrHandler } from './dist/server/entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLIENT_DIR = path.resolve(__dirname, 'dist', 'client');
const SITE_BASE = (process.env.SITE_URL || 'https://updatetls.com').replace(/\/+$/, '');
const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number.parseInt(process.env.PORT || '4321', 10);

const DEFAULT_CSP = [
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

// Starlight static Wiki pages rely on build-time is:inline scripts (ThemeProvider light-default,
// theme switcher, sidebar collapse, search shortcuts) and zero user-controlled reflection.
const WIKI_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://analytics.hicyou.de",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self' data:",
  "img-src 'self' data: https://analytics.hicyou.de",
  "connect-src 'self' https://analytics.hicyou.de",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.sh': 'text/x-shellscript; charset=utf-8',
  '.pdf': 'application/pdf',
};

function applySecurityHeaders(res, pathname, ext = '') {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');

  const isStaticInlineHtml =
    ext === '.html' &&
    (pathname === '/en/docs' ||
      pathname === '/zh/docs' ||
      pathname.startsWith('/en/docs/') ||
      pathname.startsWith('/zh/docs/') ||
      pathname.startsWith('/reports/'));
  res.setHeader('Content-Security-Policy', isStaticInlineHtml ? WIKI_CSP : DEFAULT_CSP);

  if ((pathname.startsWith('/en/docs/') || pathname.startsWith('/zh/docs/')) && pathname.endsWith('.md')) {
    const htmlCanonical = `${SITE_BASE}${pathname.slice(0, -3)}/`;
    res.setHeader('X-Robots-Tag', 'noindex, follow');
    res.setHeader('Link', `<${htmlCanonical}>; rel="canonical"`);
  }
}

function resolveStaticFile(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  if (decoded.includes('\0') || decoded.includes('\\')) return null;

  const rel = decoded.replace(/^\/+/, '');
  const candidates = [];
  if (rel === '') {
    candidates.push({ rel: 'index.html', needsTrailingSlash: false });
  } else if (decoded.endsWith('/')) {
    candidates.push({ rel: path.join(rel, 'index.html'), needsTrailingSlash: false });
  } else {
    candidates.push({ rel, needsTrailingSlash: false });
    candidates.push({ rel: path.join(rel, 'index.html'), needsTrailingSlash: true });
  }

  for (const cand of candidates) {
    const abs = path.resolve(CLIENT_DIR, cand.rel);
    if (abs !== CLIENT_DIR && !abs.startsWith(CLIENT_DIR + path.sep)) {
      continue;
    }
    try {
      const st = fs.statSync(abs);
      if (st.isFile()) {
        return { abs, size: st.size, mtime: st.mtime, needsTrailingSlash: cand.needsTrailingSlash };
      }
    } catch {
      // try next candidate
    }
  }
  return null;
}

const server = http.createServer((req, res) => {
  const method = (req.method || 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const pathname = qIdx >= 0 ? rawUrl.slice(0, qIdx) : rawUrl;
    const query = qIdx >= 0 ? rawUrl.slice(qIdx) : '';
    const hit = resolveStaticFile(pathname);
    if (hit) {
      if (hit.needsTrailingSlash) {
        applySecurityHeaders(res, pathname);
        res.statusCode = 301;
        res.setHeader('Location', `${pathname}/${query}`);
        res.setHeader('Cache-Control', 'public, max-age=3600, s-maxage=3600');
        res.end();
        return;
      }
      const ext = path.extname(hit.abs).toLowerCase();
      applySecurityHeaders(res, pathname, ext);
      res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');
      res.setHeader('Content-Length', String(hit.size));
      res.setHeader('Last-Modified', hit.mtime.toUTCString());
      if (pathname.startsWith('/_astro/') || pathname.startsWith('/_wiki_astro/')) {
        res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
      } else if (pathname === '/probe.sh') {
        res.setHeader('Cache-Control', 'public, max-age=300, s-maxage=600');
      } else {
        res.setHeader('Cache-Control', 'public, max-age=0, s-maxage=3600, stale-while-revalidate=86400');
      }
      res.statusCode = 200;
      if (method === 'HEAD') {
        res.end();
        return;
      }
      const stream = fs.createReadStream(hit.abs);
      stream.on('error', () => {
        if (!res.headersSent) res.statusCode = 500;
        res.end();
      });
      stream.pipe(res);
      return;
    }
  }

  ssrHandler(req, res);
});

server.listen(PORT, HOST, () => {
  console.log(`[updatetls] server listening on http://${HOST}:${PORT}`);
});

function shutdown(sig) {
  console.log(`[updatetls] received ${sig}, shutting down...`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
