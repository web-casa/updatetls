import type { APIRoute } from 'astro';
import { MATRIX_DATA_VERSION, MATRIX_ITEMS, MATRIX_UPDATED_AT } from '../../../data/pqcMatrixBilingual';

export const GET: APIRoute = async ({ url }) => {
  const category = url.searchParams.get('category');
  const product = url.searchParams.get('product');
  const status = url.searchParams.get('status');
  const verified = url.searchParams.get('verified');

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
  if (verified && verified !== 'all') {
    items = items.filter((item) => item.verificationTier === verified);
  }

  return new Response(
    JSON.stringify(
      {
        schema: 'updatetls.pqc-matrix.v1',
        dataVersion: MATRIX_DATA_VERSION,
        updatedAt: MATRIX_UPDATED_AT,
        count: items.length,
        liveTestedCount: items.filter((i) => i.verificationTier === 'live_tested_ovh_pve' || i.verificationTier === 'live_tested_ci').length,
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
