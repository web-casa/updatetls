import type { APIRoute } from 'astro';
import { MATRIX_ITEMS } from '../../../data/pqcMatrixBilingual';

export const GET: APIRoute = async ({ url }) => {
  const category = url.searchParams.get('category');
  const product = url.searchParams.get('product');
  const status = url.searchParams.get('status');

  let items = MATRIX_ITEMS;
  if (category && category !== 'all') {
    items = items.filter((item) => item.category === category);
  }
  if (product) {
    const q = product.toLowerCase();
    items = items.filter((item) => item.slug === q || item.name.toLowerCase().includes(q));
  }
  if (status && status !== 'all') {
    items = items.filter((item) => item.status === status);
  }

  return new Response(
    JSON.stringify(
      {
        schema: 'updatetls.pqc-matrix.v1',
        updatedAt: '2026-12-09',
        count: items.length,
        data: items,
      },
      null,
      2
    ),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=300, s-maxage=3600',
      },
    }
  );
};
