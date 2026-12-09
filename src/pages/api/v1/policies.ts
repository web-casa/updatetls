import type { APIRoute } from 'astro';
import rawPolicies from '../../../../data/tls-policies.json';

export const GET: APIRoute = async () => {
  return new Response(JSON.stringify(rawPolicies, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=300, s-maxage=3600',
    },
  });
};
