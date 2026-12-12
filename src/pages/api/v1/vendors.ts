import type { APIRoute } from 'astro';
import vendorsData from '../../../../data/vendors.json';

export const GET: APIRoute = async ({ url }) => {
  const vendor = (url.searchParams.get('vendor') ?? '').trim().toLowerCase();
  const category = (url.searchParams.get('category') ?? '').trim().toLowerCase();
  const capability = (url.searchParams.get('capability') ?? '').trim().toLowerCase();

  if (vendor.length > 64 || category.length > 32 || capability.length > 32) {
    return new Response(JSON.stringify({ error: 'Filter parameter exceeds max length.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }

  let items = vendorsData.vendors;
  if (vendor) items = items.filter((v) => v.slug === vendor);
  if (category) items = items.filter((v) => v.category === category);
  if (capability) {
    items = items.filter((v) => v.products.some((p) => p.category === capability));
  }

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
        'Cache-Control': 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400',
      },
    }
  );
};
