import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import { buildIndex, getEntry, hasTranslation, hrefFor, DEFAULT_LOCALE, GENERATED_PAGES, LOCALES } from './lib/wiki/content-index.mjs';
import { markdownHref } from './lib/wiki/markdown-export.mjs';
import { buildWikiSeoTitle } from './lib/wiki/seo-title.mjs';

const HREFLANG_TO_LOCALE: Record<string, string> = { en: 'en', 'zh-Hans': 'zh', 'zh-CN': 'zh', zh: 'zh' };

type Sidebar = App.Locals['starlightRoute']['sidebar'];
type SidebarLink = Extract<Sidebar[number], { type: 'link' }>;

const links = (items: Sidebar): SidebarLink[] => items.flatMap((i) => (i.type === 'group' ? links(i.entries) : [i]));

function hideDrafts(sidebar: Sidebar, drafts: Map<string, string | null>): Sidebar {
	return sidebar.flatMap((item): Sidebar => {
		if (item.type === 'group') {
			const entries = hideDrafts(item.entries, drafts);
			return entries.length ? [{ ...item, entries }] : [];
		}
		if (!drafts.has(item.href) || item.isCurrent) return [item];
		const target = drafts.get(item.href);
		return target ? [{ ...item, href: target, badge: { text: 'EN', variant: 'default' } }] : [];
	});
}

function safeJsonLd(value: unknown): string {
	return JSON.stringify(value)
		.replace(/</g, '\\u003c')
		.replace(/>/g, '\\u003e')
		.replace(/&/g, '\\u0026')
		.replace(/\u2028/g, '\\u2028')
		.replace(/\u2029/g, '\\u2029');
}

export const onRequest = defineRouteMiddleware((context) => {
	const route = context.locals.starlightRoute;
	const data = route.entry.data as typeof route.entry.data & {
		id?: string;
		noindex?: boolean;
		status?: string;
		lastReviewed?: Date;
		kind?: string;
		topic?: string;
	};
	const index = buildIndex();
	const site = context.site!;
	const locale = route.locale === 'zh' ? 'zh' : DEFAULT_LOCALE;
	const { head } = route;

	// Ensure hreflang alternates only point at pages that exist, and point sitemap link to main site's /sitemap-index.xml.
	const generatedHrefs = new Set(LOCALES.flatMap((loc: string) => GENERATED_PAGES.map((slug: string) => hrefFor(loc, slug))));
	route.head = head
		.map((tag) => {
			if (tag.tag === 'link' && tag.attrs?.rel === 'sitemap') {
				return { ...tag, attrs: { ...tag.attrs, href: '/sitemap-index.xml' } };
			}
			return tag;
		})
		.filter((tag) => {
			if (tag.tag !== 'link' || tag.attrs?.rel !== 'alternate' || !tag.attrs.hreflang) return true;
			if (data.id) {
				const loc = HREFLANG_TO_LOCALE[String(tag.attrs.hreflang)];
				return !loc || hasTranslation(data.id, loc, index);
			}
			const pathname = tag.attrs.href ? new URL(String(tag.attrs.href), site).pathname : '';
			return generatedHrefs.has(pathname) || pathname === '/en/docs/' || pathname === '/zh/docs/';
		});

	// Fix generated tool links in sidebar to point at current locale.
	const fixGeneratedLinks = (items: typeof route.sidebar): typeof route.sidebar =>
		items.map((item) => {
			if (item.type === 'group') return { ...item, entries: fixGeneratedLinks(item.entries) };
			for (const g of GENERATED_PAGES) {
				if (item.href.endsWith(`/${g}/`) || item.href === `/${g}/`) {
					const href = hrefFor(locale, g);
					const isCurrent = context.url.pathname === href;
					return { ...item, href, isCurrent, attrs: { ...item.attrs, ...(isCurrent && { 'aria-current': 'page' }) } };
				}
			}
			return item;
		});
	route.sidebar = hideDrafts(fixGeneratedLinks(route.sidebar), index.draftRedirects);

	if (route.hasSidebar) {
		const order = links(route.sidebar);
		const at = order.findIndex((l) => l.isCurrent);
		if (at !== -1) {
			const { prev, next } = route.pagination;
			if (prev) route.pagination.prev = order[at - 1] && { ...prev, ...order[at - 1] };
			if (next) route.pagination.next = order[at + 1] && { ...next, ...order[at + 1] };
		}
	}

	const indexed = data.id ? index.byKey.get(`${locale}:${data.id}`) : undefined;
	const noindex = route.isFallback || (indexed ? indexed.noindex : Boolean(data.noindex));
	if (noindex) {
		route.head = route.head.filter((tag) => !(tag.tag === 'link' && tag.attrs?.rel === 'alternate' && tag.attrs.hreflang));
		route.head.push({ tag: 'meta', attrs: { name: 'robots', content: 'noindex, follow' } });
		route.entry = { ...route.entry, data: { ...route.entry.data, pagefind: false } };
		return;
	}

	route.head.push({ tag: 'meta', attrs: { name: 'robots', content: 'max-image-preview:large' } });

	const pageUrl = new URL(context.url.pathname, site).href;
	const docsRootUrl = new URL(hrefFor(locale, ''), site).href;
	const siteHomeUrl = new URL(`/${locale}/`, site).href;
	const docsTitle = locale === 'zh' ? 'UpdateTLS 知识库' : 'UpdateTLS Docs';

	if (!data.id || data.template === 'splash') {
		const isDocsHome = context.url.pathname === hrefFor(locale, '');
		if (isDocsHome && data.title) {
			route.head = route.head.map((tag) =>
				tag.tag === 'title' ? { ...tag, content: data.title } : tag
			);
		}
		const crumbs: { name: string; item: string }[] = [
			{ name: locale === 'zh' ? 'UpdateTLS 首页' : 'UpdateTLS Home', item: siteHomeUrl },
			{ name: docsTitle, item: docsRootUrl },
		];
		if (!isDocsHome) {
			crumbs.push({ name: data.title, item: pageUrl });
		}
		const collectionGraph: object[] = [
			{
				'@type': 'CollectionPage',
				name: data.title,
				description: data.description,
				inLanguage: locale === 'zh' ? 'zh-Hans' : 'en',
				url: pageUrl,
				publisher: { '@type': 'Organization', name: 'UpdateTLS', url: siteHomeUrl, logo: new URL('/og-card.png', site).href },
			},
			{
				'@type': 'BreadcrumbList',
				itemListElement: crumbs.map((c, i) => ({ '@type': 'ListItem', position: i + 1, ...c })),
			},
		];
		route.head.push({
			tag: 'script',
			attrs: { type: 'application/ld+json' },
			content: safeJsonLd({ '@context': 'https://schema.org', '@graph': collectionGraph }),
		});
		return;
	}

	// Advertise plain-Markdown twin for AI agents.
	route.head.push({
		tag: 'link',
		attrs: { rel: 'alternate', type: 'text/markdown', href: new URL(markdownHref(context.url.pathname), site).href },
	});

	// Upgrade SERP <title>, og:title, twitter:title, and TechArticle headline with
	// PQC / TLS upgrade intent while preserving concise sidebar labels.
	const seo = buildWikiSeoTitle({
		id: data.id,
		title: data.title,
		topic: data.topic,
		kind: data.kind,
		locale,
	});
	let hasTwitterTitle = false;
	route.head = route.head.map((tag) => {
		if (tag.tag === 'title') {
			return { ...tag, content: seo.fullTitle };
		}
		if (tag.tag === 'meta' && tag.attrs?.property === 'og:title') {
			return { ...tag, attrs: { ...tag.attrs, content: seo.headline } };
		}
		if (tag.tag === 'meta' && tag.attrs?.name === 'twitter:title') {
			hasTwitterTitle = true;
			return { ...tag, attrs: { ...tag.attrs, content: seo.headline } };
		}
		return tag;
	});
	if (!hasTwitterTitle) {
		route.head.push({ tag: 'meta', attrs: { name: 'twitter:title', content: seo.headline } });
	}

	// Structured JSON-LD (TechArticle + BreadcrumbList).
	const topic = index.taxonomy.find((t: any) => t.id === data.topic);
	const crumbs: { name: string; item: string }[] = [
		{ name: docsTitle, item: docsRootUrl },
	];
	if (topic) {
		crumbs.push({ name: topic.label[locale] ?? topic.label.en, item: docsRootUrl + `#topic-${topic.id}` });
	}
	crumbs.push({ name: data.title, item: pageUrl });

	const graph: object[] = [
		{
			'@type': 'TechArticle',
			headline: seo.headline,
			description: data.description,
			inLanguage: locale === 'zh' ? 'zh-Hans' : 'en',
			url: pageUrl,
			author: { '@type': 'Organization', name: 'UpdateTLS', url: new URL(`/${locale}/`, site).href },
			...(data.lastReviewed && { dateModified: data.lastReviewed.toISOString().slice(0, 10) }),
		},
		{
			'@type': 'BreadcrumbList',
			itemListElement: crumbs.map((c, i) => ({ '@type': 'ListItem', position: i + 1, ...c })),
		},
	];
	route.head.push({
		tag: 'script',
		attrs: { type: 'application/ld+json' },
		content: safeJsonLd({ '@context': 'https://schema.org', '@graph': graph }),
	});
});
