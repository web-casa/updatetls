import type { APIRoute } from 'astro';
import observatoryData from '../../../../data/observatory-latest.json';

function csvCell(v: unknown): string {
  const raw = String(v ?? '').replace(/[\r\n]+/g, ' ');
  // Neutralize spreadsheet formula injection even after leading whitespace/tabs
  const safe = /^[\s\t]*[=+\-@]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export const GET: APIRoute = async ({ url }) => {
  const format = (url.searchParams.get('format') ?? 'json').trim().toLowerCase();

  if (format === 'csv') {
    const header = [
      'rank',
      'host',
      'status',
      'attempts',
      'tlsVersion',
      'negotiatedGroup',
      'isHybridMlKem',
      'isPureMlKem',
      'http3Status',
      'cdnDetected',
      'chrome2027Status',
      'lifecycleStatus',
      'issuedValidityDays',
      'scannedAt',
      'error',
    ].join(',');
    const rows = observatoryData.samples.map((s) =>
      [
        s.rank,
        s.host,
        s.status,
        s.attempts,
        s.tlsVersion ?? '',
        s.negotiatedGroup ?? '',
        Boolean(s.isHybridMlKem),
        Boolean((s as Record<string, unknown>).isPureMlKem),
        s.http3Status ?? '',
        s.cdnDetected ?? '',
        s.chrome2027Status ?? '',
        s.lifecycleStatus ?? '',
        s.issuedValidityDays ?? '',
        s.scannedAt ?? '',
        s.error ?? '',
      ]
        .map(csvCell)
        .join(',')
    );
    const body = `${header}\n${rows.join('\n')}\n`;
    return new Response(body, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="updatetls-observatory-tranco-${observatoryData.metadata.trancoListId || 'latest'}.csv"`,
        'Cache-Control': 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
      },
    });
  }

  return new Response(JSON.stringify(observatoryData, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
    },
  });
};
