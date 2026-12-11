import type { APIRoute } from 'astro';
import { MATRIX_ITEMS } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';
import { getLatestSiteLastmod, renderSitemapIndexXml } from '../lib/seoSitemap';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const lastmod = getLatestSiteLastmod(MATRIX_ITEMS);
  const xml = renderSitemapIndexXml([
    { loc: `${base}/sitemap-en.xml`, lastmod },
    { loc: `${base}/sitemap-zh.xml`, lastmod },
  ]);
  return new Response(xml, {
    status: 200,
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
    },
  });
};
