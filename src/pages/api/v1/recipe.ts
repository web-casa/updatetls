import type { APIRoute } from 'astro';
import { validateQueryParams } from '../../../lib/apiQueryGuard';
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
  const paramErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS, {
    os: 64,
    service: 64,
    policy: 64,
    topology: 64,
    lang: 16,
  });
  if (paramErr) {
    return jsonResponse(paramErr, 400, 'no-store');
  }

  let hasNonCanonical = false;
  for (const [, v] of url.searchParams.entries()) {
    if (v !== v.trim().toLowerCase()) {
      hasNonCanonical = true;
      break;
    }
  }

  try {
    const result = renderRecipeStrict({
      os: url.searchParams.get('os') ?? '',
      service: url.searchParams.get('service') ?? '',
      policy: url.searchParams.get('policy') ?? 'pqc-preferred',
      topology: url.searchParams.get('topology') ?? 'direct',
      lang: url.searchParams.get('lang') ?? 'en',
    });
    return jsonResponse(result, 200, hasNonCanonical ? 'no-store' : 'public, max-age=300, s-maxage=3600');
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
