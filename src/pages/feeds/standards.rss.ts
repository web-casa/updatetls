import type { APIRoute } from 'astro';
import standardsData from '../../../data/standards.json';
import { normalizeSiteBase } from '../../i18n/config';

function escXml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const items = standardsData.standards
    .map(
      (s) => `    <item>
      <guid isPermaLink="false">${escXml(`updatetls-standard-${s.id}`)}</guid>
      <title>${escXml(`${s.title.en} (${s.status.toUpperCase()} · ${s.effectiveDate})`)}</title>
      <link>${escXml(s.officialUrl)}</link>
      <pubDate>${new Date(`${s.publishedDate}T00:00:00Z`).toUTCString()}</pubDate>
      <description>${escXml(`${s.summary.en} Scope: ${s.scope}. Affected: ${s.affectedSoftware.join(', ')}. Last verified: ${s.lastVerifiedAt}.`)}</description>
    </item>`
    )
    .join('\n');

  const rss = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>UpdateTLS Post-Quantum &amp; Cryptographic Standards Tracker</title>
    <link>${escXml(`${base}/en/roadmap/`)}</link>
    <description>Verified milestones for NIST IR 8547, Chrome March 15 2027 P-256 CA, Let's Encrypt MTC, UK NCSC, and China NGCC/TLCP.</description>
    <lastBuildDate>${new Date(standardsData.updatedAt).toUTCString()}</lastBuildDate>
${items}
  </channel>
</rss>
`;

  return new Response(rss, {
    status: 200,
    headers: {
      'Content-Type': 'application/rss+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=1800',
    },
  });
};
