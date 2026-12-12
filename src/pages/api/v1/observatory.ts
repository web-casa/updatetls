import type { APIRoute } from 'astro';
import observatoryData from '../../../../data/observatory-latest.json';
import { csvBoolean, csvNumber, csvText, safeFilenameToken } from '../../../lib/csv';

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
        csvNumber(s.rank),
        csvText(s.host),
        csvText(s.status),
        csvNumber(s.attempts),
        csvText(s.tlsVersion ?? ''),
        csvText(s.negotiatedGroup ?? ''),
        csvBoolean(Boolean(s.isHybridMlKem)),
        csvBoolean(Boolean((s as { isPureMlKem?: boolean }).isPureMlKem)),
        csvText(s.http3Status ?? ''),
        csvText(s.cdnDetected ?? ''),
        csvText(s.chrome2027Status ?? ''),
        csvText(s.lifecycleStatus ?? ''),
        csvNumber(s.issuedValidityDays),
        csvText(s.scannedAt ?? ''),
        csvText(s.error ?? ''),
      ].join(',')
    );
    const body = `${header}\n${rows.join('\n')}\n`;
    const listToken = safeFilenameToken(observatoryData.metadata.trancoListId, 'latest');
    return new Response(body, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="updatetls-observatory-tranco-${listToken}.csv"`,
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
      },
    });
  }

  return new Response(JSON.stringify(observatoryData, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
    },
  });
};
