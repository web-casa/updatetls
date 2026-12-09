import type { APIRoute } from 'astro';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap>
    <loc>${base}/sitemap-en.xml</loc>
    <lastmod>2026-12-09</lastmod>
  </sitemap>
  <sitemap>
    <loc>${base}/sitemap-zh.xml</loc>
    <lastmod>2026-12-09</lastmod>
  </sitemap>
</sitemapindex>`;
  return new Response(xml, {
    status: 200,
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
};
