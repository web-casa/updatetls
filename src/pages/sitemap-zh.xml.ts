import type { APIRoute } from 'astro';
import { MATRIX_ITEMS, docHrefForItem } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';
import { buildLocaleSitemapEntries, renderUrlsetXml } from '../lib/seoSitemap';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const xml = renderUrlsetXml(buildLocaleSitemapEntries(base, 'zh', MATRIX_ITEMS, docHrefForItem));

  return new Response(xml, {
    status: 200,
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
    },
  });
};
