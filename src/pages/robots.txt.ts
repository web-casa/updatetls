import type { APIRoute } from 'astro';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const body = [
    'User-agent: *',
    'Allow: /',
    'Disallow: /api/scan',
    '',
    `Sitemap: ${base}/sitemap-index.xml`,
    `# AI Agent & LLM Discovery: ${base}/llms.txt`,
  ].join('\n') + '\n';

  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    },
  });
};
