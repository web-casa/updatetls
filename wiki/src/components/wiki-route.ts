import { labels } from '../lib/wiki/vocab.mjs';

export function wikiRoute(locals: App.Locals) {
	const route = locals.starlightRoute;
	const data = route.entry.data as Record<string, any>;
	const locale: 'en' | 'zh' = route.locale === 'zh' ? 'zh' : 'en';
	const t = labels(locale);
	const isWiki = Boolean(data.id);
	return { route, data, t, isWiki, locale };
}
