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
  const entries = standardsData.standards
    .map(
      (s) => `  <entry>
    <id>${escXml(`${base}/en/roadmap/#${s.id}`)}</id>
    <title>${escXml(`${s.title.en} (${s.status.toUpperCase()} · ${s.effectiveDate})`)}</title>
    <link href="${escXml(s.officialUrl)}" rel="alternate"/>
    <published>${escXml(s.publishedDate)}T00:00:00Z</published>
    <updated>${escXml(s.lastVerifiedAt)}T00:00:00Z</updated>
    <author><name>${escXml(s.authority)}</name></author>
    <summary>${escXml(`${s.summary.en} Scope: ${s.scope}. Affected: ${s.affectedSoftware.join(', ')}.`)}</summary>
  </entry>`
    )
    .join('\n');

  const atom = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${escXml(`${base}/feeds/standards.xml`)}</id>
  <title>UpdateTLS Post-Quantum &amp; Cryptographic Standards Tracker</title>
  <subtitle>Verified milestones for NIST IR 8547, Chrome 2027 P-256 CA, Let's Encrypt MTC, UK NCSC, and China NGCC/TLCP.</subtitle>
  <link href="${escXml(`${base}/feeds/standards.xml`)}" rel="self" type="application/atom+xml"/>
  <link href="${escXml(`${base}/en/roadmap/`)}" rel="alternate"/>
  <updated>${escXml(standardsData.updatedAt)}</updated>
${entries}
</feed>
`;

  return new Response(atom, {
    status: 200,
    headers: {
      'Content-Type': 'application/atom+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=1800',
    },
  });
};
