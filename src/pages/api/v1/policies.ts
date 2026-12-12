import type { APIRoute } from 'astro';
import rawPolicies from '../../../../data/tls-policies.json';
import { validateQueryParams } from '../../../lib/apiQueryGuard';

const ALLOWED_PARAMS = new Set<string>();

export const GET: APIRoute = async ({ url }) => {
  const queryErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS);
  if (queryErr) {
    return new Response(JSON.stringify({ error: queryErr.error, code: queryErr.code }), {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'no-store',
      },
    });
  }

  return new Response(JSON.stringify(rawPolicies, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=300, s-maxage=3600',
    },
  });
};
