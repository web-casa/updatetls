import type { APIRoute } from 'astro';
import { RecipeValidationError, renderRecipeStrict } from '../../../lib/recipeEngine';

const ALLOWED_PARAMS = new Set(['os', 'service', 'policy', 'topology', 'lang']);

function jsonResponse(body: unknown, status: number, cacheControl: string): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': cacheControl,
    },
  });
}

export const GET: APIRoute = async ({ url }) => {
  const seen = new Set<string>();
  for (const key of url.searchParams.keys()) {
    if (!ALLOWED_PARAMS.has(key)) {
      return jsonResponse(
        { code: 'unknown_param', error: `unknown query parameter "${key}"` },
        400,
        'no-store'
      );
    }
    if (seen.has(key)) {
      return jsonResponse(
        { code: 'duplicate_param', error: `duplicate query parameter "${key}"` },
        400,
        'no-store'
      );
    }
    seen.add(key);
  }

  try {
    const result = renderRecipeStrict({
      os: url.searchParams.get('os') ?? '',
      service: url.searchParams.get('service') ?? '',
      policy: url.searchParams.get('policy') ?? 'pqc-preferred',
      topology: url.searchParams.get('topology') ?? 'direct',
      lang: url.searchParams.get('lang') ?? 'en',
    });
    return jsonResponse(result, 200, 'public, max-age=300, s-maxage=3600');
  } catch (err) {
    if (err instanceof RecipeValidationError) {
      return jsonResponse({ code: err.code, error: err.message }, 400, 'no-store');
    }
    console.error('[api/v1/recipe] internal render error:', err);
    return jsonResponse(
      { code: 'internal_error', error: 'failed rendering recipe' },
      500,
      'no-store'
    );
  }
};
