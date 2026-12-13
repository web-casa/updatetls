import type { APIRoute } from 'astro';
import benchmarksData from '../../../../data/benchmarks-latest.json';
import { csvBoolean, csvNumber, csvText, safeFilenameToken } from '../../../lib/csv';
import { validateQueryParams } from '../../../lib/apiQueryGuard';

const ALLOWED_PARAMS = new Set(['format', 'stack', 'group']);

export const GET: APIRoute = async ({ url }) => {
  const paramErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS, { format: 16, stack: 64, group: 64 });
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

  const format = (url.searchParams.get('format') || 'json').trim().toLowerCase();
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

  const stackFilter = (url.searchParams.get('stack') || '').trim().toLowerCase();
  const groupFilter = (url.searchParams.get('group') || '').trim().toLowerCase();

  let filtered = benchmarksData.results;
  if (stackFilter) {
    filtered = filtered.filter((r) => r.stack.toLowerCase().includes(stackFilter));
  }
  if (groupFilter) {
    filtered = filtered.filter(
      (r) =>
        r.groupName.toLowerCase() === groupFilter ||
        r.groupId.toLowerCase() === groupFilter
    );
  }

  const cacheControl =
    stackFilter || (groupFilter && filtered.length === 0)
      ? 'no-store'
      : 'public, max-age=3600, s-maxage=3600';

  if (format === 'csv') {
    const headers = [
      'stack',
      'stack_version',
      'group_id',
      'group_std_name',
      'is_pqc',
      'is_pure_pqc',
      'status',
      'negotiated_cipher',
      'samples',
      'p50_ms',
      'p95_ms',
      'p99_ms',
      'mean_ms',
      'p50_delta_ms',
      'p50_delta_pct',
      'handshakes_per_sec_1c',
      'handshakes_per_sec_4c',
      'client_hello_record_bytes',
      'server_hello_record_bytes',
      'hello_retry_observed',
    ];
    const lines = [headers.join(',')];
    for (const r of filtered) {
      lines.push(
        [
          csvText(r.stack),
          csvText(r.stackVersion),
          csvText(r.groupId),
          csvText(r.groupName),
          csvBoolean(r.isPqc),
          csvBoolean(r.isPurePqc),
          csvText(r.status),
          csvText(r.negotiatedCipher ?? ''),
          csvNumber(r.samples),
          csvNumber(r.p50Ms),
          csvNumber(r.p95Ms),
          csvNumber(r.p99Ms),
          csvNumber(r.meanMs),
          csvNumber(r.p50DeltaMs),
          csvNumber(r.p50DeltaPct),
          csvNumber(r.handshakesPerSec1),
          csvNumber(r.handshakesPerSec4),
          csvNumber(r.clientHelloRecordBytes),
          csvNumber(r.serverHelloRecordBytes),
          csvBoolean(r.helloRetryObserved),
        ].join(',')
      );
    }
    const stamp = safeFilenameToken(benchmarksData.metadata.generatedAt.slice(0, 10));
    return new Response(lines.join('\n') + '\n', {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="updatetls-benchmarks-${stamp}.csv"`,
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': cacheControl,
      },
    });
  }

  return new Response(
    JSON.stringify(
      {
        ...benchmarksData,
        count: filtered.length,
        results: filtered,
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': cacheControl,
      },
    }
  );
};
