import type { APIRoute } from 'astro';
import { MATRIX_ITEMS, docHrefForItem } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const staticPaths = [
    '',
    'march-2027',
    'ai-era-security',
    'chrome-2027',
    'chrome-2027/leaf-vs-ca',
    'chrome-2027/check-chain',
    'guides/nist-ir-8547',
    'docs',
    'docs/glossary',
    'docs/graph',
    'docs/methodology',
    'matrix',
    'generator',
    'audit',
    'project',
    'browser',
    'gm',
    'fleet',
    'roadmap',
  ];
  const entries = [
    ...staticPaths.map((p) => ({
      loc: p ? `${base}/en/${p}/` : `${base}/en/`,
      lastmod: '2026-12-10',
    })),
    ...MATRIX_ITEMS.map((item) => ({
      loc: `${base}${docHrefForItem(item, 'en')}`,
      lastmod: item.evidence.verifiedAt,
    })),
  ];

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${entries.map((e) => `  <url><loc>${e.loc}</loc><lastmod>${e.lastmod}</lastmod></url>`).join('\n')}
</urlset>`;

  return new Response(xml, {
    status: 200,
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
};
