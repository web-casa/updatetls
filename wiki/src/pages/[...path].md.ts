import type { APIRoute, GetStaticPaths } from 'astro';
import { exportable, markdownHref, toMarkdown } from '../lib/wiki/markdown-export.mjs';

export const getStaticPaths: GetStaticPaths = () =>
	exportable().map((entry: any) => ({
		params: { path: markdownHref(entry.href).slice(1, -'.md'.length) },
		props: { entry },
	}));

export const GET: APIRoute = ({ props, site }) =>
	new Response(toMarkdown(props.entry, site!), { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });
