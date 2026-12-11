import type { APIRoute } from 'astro';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const body = [
    'User-agent: *',
    'Allow: /',
    'Disallow: /api/scan',
    '',
    '# Explicitly allow major AI search & retrieval crawlers on public content',
    'User-agent: OAI-SearchBot',
    'Allow: /',
    'Disallow: /api/scan',
    '',
    'User-agent: PerplexityBot',
    'Allow: /',
    'Disallow: /api/scan',
    '',
    'User-agent: Claude-SearchBot',
    'Allow: /',
    'Disallow: /api/scan',
    '',
    'User-agent: Google-Extended',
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
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
    },
  });
};
