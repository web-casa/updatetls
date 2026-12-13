import type { APIRoute } from 'astro';
import globalObservatoryData from '../../../../data/observatory-latest.json';
import cnObservatoryData from '../../../../data/observatory-cn-latest.json';
import { csvBoolean, csvNumber, csvText, safeFilenameToken } from '../../../lib/csv';
import { validateQueryParams } from '../../../lib/apiQueryGuard';

const ALLOWED_PARAMS = new Set(['dataset', 'format']);

interface ObservatorySampleRow {
  rank: number;
  host: string;
  category?: string;
  status: string;
  attempts: number;
  tlsVersion?: string;
  negotiatedGroup?: string;
  isHybridMlKem?: boolean;
  isPureMlKem?: boolean;
  http3Status?: string;
  cdnDetected?: string;
  chrome2027Status?: string;
  lifecycleStatus?: string;
  issuedValidityDays?: number;
  tlcpStatus?: string;
  tlcpCipher?: string;
  scannedAt?: string;
  error?: string;
}

type ObservatoryDatasetDoc = Omit<typeof globalObservatoryData, 'samples'> & {
  samples: ObservatorySampleRow[];
};

export const GET: APIRoute = async ({ url }) => {
  const paramErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS, {
    dataset: 16,
    format: 16,
  });
  if (paramErr) {
    return new Response(JSON.stringify(paramErr), {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
      },
    });
  }

  const rawDataset = url.searchParams.get('dataset') ?? 'global';
  const rawFormat = url.searchParams.get('format') ?? 'json';
  const dataset = rawDataset.trim().toLowerCase();
  const format = rawFormat.trim().toLowerCase();

  if (dataset !== 'global' && dataset !== 'cn') {
    return new Response(JSON.stringify({ code: 'invalid_dataset', error: 'dataset must be "global" or "cn"' }), {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
      },
    });
  }
  if (format !== 'json' && format !== 'csv') {
    return new Response(JSON.stringify({ code: 'invalid_format', error: 'format must be "json" or "csv"' }), {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
      },
    });
  }

  const hasNonCanonical = rawDataset !== dataset || rawFormat !== format;
  const cacheControl = hasNonCanonical
    ? 'no-store'
    : 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400';

  const selectedData = (dataset === 'cn' ? cnObservatoryData : globalObservatoryData) as ObservatoryDatasetDoc;

  if (format === 'csv') {
    const header = [
      'rank',
      'host',
      'category',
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
      'tlcpStatus',
      'tlcpCipher',
      'scannedAt',
      'error',
    ].join(',');
    const rows = selectedData.samples.map((s) =>
      [
        csvNumber(s.rank),
        csvText(s.host),
        csvText(s.category ?? ''),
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
        csvText(s.tlcpStatus ?? ''),
        csvText(s.tlcpCipher ?? ''),
        csvText(s.scannedAt ?? ''),
        csvText(s.error ?? ''),
      ].join(',')
    );
    const body = `${header}\n${rows.join('\n')}\n`;
    const listToken = safeFilenameToken(selectedData.metadata.trancoListId, 'latest');
    const dsPrefix = dataset === 'cn' ? 'cn-500' : 'global-1000';
    return new Response(body, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="updatetls-observatory-${dsPrefix}-${listToken}.csv"`,
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': cacheControl,
      },
    });
  }

  return new Response(JSON.stringify(selectedData, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': cacheControl,
    },
  });
};
