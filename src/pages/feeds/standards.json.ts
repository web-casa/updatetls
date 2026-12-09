import type { APIRoute } from 'astro';
import standardsData from '../../../data/standards.json';
import { normalizeSiteBase } from '../../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const feed = {
    version: 'https://jsonfeed.org/version/1.1',
    title: 'UpdateTLS Post-Quantum & Cryptographic Standards Tracker',
    home_page_url: `${base}/en/roadmap/`,
    feed_url: `${base}/feeds/standards.json`,
    description:
      'Verified milestones for NIST FIPS 203/204/205, NIST IR 8547, Chrome March 15 2027 P-256 CA distrust, Let’s Encrypt MTC, UK NCSC, and China NGCC / GB/T 38636 TLCP.',
    items: standardsData.standards.map((s) => ({
      id: `${base}/en/roadmap/#${s.id}`,
      url: s.officialUrl,
      external_url: s.officialUrl,
      title: `${s.title.en} [${s.status.toUpperCase()} · Effective ${s.effectiveDate}]`,
      content_text: `${s.summary.en} Scope: ${s.scope}. Affected: ${s.affectedSoftware.join(', ')}. Last verified: ${s.lastVerifiedAt}.`,
      date_published: `${s.publishedDate}T00:00:00Z`,
      date_modified: `${s.lastVerifiedAt}T00:00:00Z`,
      tags: [s.authority, s.region, s.status],
    })),
  };

  return new Response(JSON.stringify(feed, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/feed+json; charset=utf-8',
      'Cache-Control': 'public, max-age=1800',
    },
  });
};
