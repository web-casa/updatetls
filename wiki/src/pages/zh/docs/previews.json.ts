import type { APIRoute } from 'astro';
import { previews } from '../../../lib/wiki/previews.mjs';

export const GET: APIRoute = () =>
	new Response(JSON.stringify(previews('zh')), { headers: { 'Content-Type': 'application/json; charset=utf-8' } });
