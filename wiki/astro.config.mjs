// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { unified } from '@astrojs/markdown-remark';
import remarkDirective from 'remark-directive';
import remarkWiki from './src/lib/wiki/remark-wiki.mjs';
import { buildIndex } from './src/lib/wiki/content-index.mjs';

const SITE = process.env.SITE_URL ?? 'https://updatetls.dev';
const index = buildIndex();

const topicGroups = index.taxonomy
	.filter((t) => index.entries.some((e) => e.topic === t.id && e.locale === 'en'))
	.map((t) => ({
		label: t.label.en,
		translations: { 'zh-Hans': t.label.zh },
		items: [{ autogenerate: { directory: `docs/${t.id}` } }],
	}));

export default defineConfig({
	site: SITE,
	trailingSlash: 'always',
	build: {
		assets: '_wiki_astro',
	},
	markdown: {
		processor: unified({ remarkPlugins: [remarkDirective, remarkWiki] }),
	},
	integrations: [
		starlight({
			title: { en: 'UpdateTLS Docs', 'zh-Hans': 'UpdateTLS 知识库' },
			description: 'Evidence-driven Post-Quantum Cryptography & TLS compatibility knowledge base.',
			defaultLocale: 'en',
			locales: {
				en: { label: 'English', lang: 'en' },
				zh: { label: '简体中文', lang: 'zh-Hans' },
			},
			head: [
				{ tag: 'link', attrs: { rel: 'icon', href: '/favicon.svg', type: 'image/svg+xml' } },
			],
			lastUpdated: false,
			routeMiddleware: './src/route-data.ts',
			customCss: [
				'./src/theme/styles/layers.css',
				'./src/theme/styles/tokens.css',
				'./src/theme/styles/centered-reading.css',
				'./src/theme/styles/common.css',
				'./src/theme/styles/wiki.css',
				'./src/theme/styles/casa.css',
			],
			components: {
				ThemeProvider: './src/theme/overrides/ThemeProvider.astro',
				PageFrame: './src/theme/overrides/PageFrame.astro',
				Header: './src/theme/overrides/Header.astro',
				SiteTitle: './src/theme/overrides/SiteTitle.astro',
				Pagination: './src/theme/overrides/Pagination.astro',
				Sidebar: './src/theme/overrides/Sidebar.astro',
				ThemeSelect: './src/theme/overrides/ThemeSelect.astro',
				Search: './src/theme/overrides/Search.astro',
				PageSidebar: './src/components/PageSidebar.astro',
				PageTitle: './src/components/PageTitle.astro',
				MarkdownContent: './src/components/MarkdownContent.astro',
			},
			sidebar: [
				{ label: 'Knowledge Base Home', translations: { 'zh-Hans': '知识库首页' }, link: '/docs/' },
				...topicGroups,
				{
					label: 'A–Z Index',
					translations: { 'zh-Hans': 'A–Z 索引' },
					link: '/docs/glossary/',
					attrs: { class: 'sidebar-tool', 'data-tool': 'glossary' },
				},
				{
					label: 'Knowledge Graph',
					translations: { 'zh-Hans': '关系图谱' },
					link: '/docs/graph/',
					attrs: { class: 'sidebar-tool', 'data-tool': 'graph' },
				},
				{
					label: 'Methodology',
					translations: { 'zh-Hans': '方法论' },
					link: '/docs/methodology/',
					attrs: { class: 'sidebar-tool', 'data-tool': 'about' },
				},
			],
		}),
	],
});
