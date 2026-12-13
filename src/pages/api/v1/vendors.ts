import type { APIRoute } from 'astro';
import vendorsData from '../../../../data/vendors.json';
import { validateQueryParams } from '../../../lib/apiQueryGuard';

const ALLOWED_PARAMS = new Set(['vendor', 'category', 'capability']);

export const GET: APIRoute = async ({ url }) => {
  const paramErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS, {
    vendor: 64,
    category: 32,
    capability: 32,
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

  const vendor = (url.searchParams.get('vendor') ?? '').trim().toLowerCase();
  const category = (url.searchParams.get('category') ?? '').trim().toLowerCase();
  const capability = (url.searchParams.get('capability') ?? '').trim().toLowerCase();

  let items = vendorsData.vendors;
  if (vendor) items = items.filter((v) => v.slug === vendor);
  if (category) items = items.filter((v) => v.category === category);
  if (capability) {
    items = items.filter((v) => v.products.some((p) => p.category === capability));
  }

  const rawVendor = url.searchParams.get('vendor') ?? '';
  const rawCategory = url.searchParams.get('category') ?? '';
  const rawCapability = url.searchParams.get('capability') ?? '';
  const hasNonCanonical =
    rawVendor !== rawVendor.trim().toLowerCase() ||
    rawCategory !== rawCategory.trim().toLowerCase() ||
    rawCapability !== rawCapability.trim().toLowerCase();

  return new Response(
    JSON.stringify(
      {
        schema: vendorsData.schema,
        updatedAt: vendorsData.updatedAt,
        methodologyNote: vendorsData.methodologyNote,
        count: items.length,
        vendors: items,
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control':
          hasNonCanonical || ((vendor || category || capability) && items.length === 0)
            ? 'no-store'
            : 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
      },
    }
  );
};
