import type { APIRoute } from 'astro';
import { siteGraph } from '../../../lib/wiki/graph.mjs';

export const GET: APIRoute = () =>
	new Response(JSON.stringify(siteGraph('zh')), { headers: { 'Content-Type': 'application/json; charset=utf-8' } });
