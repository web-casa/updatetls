// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { unified } from '@astrojs/markdown-remark';
import remarkDirective from 'remark-directive';
import remarkWiki from './src/lib/wiki/remark-wiki.mjs';
import { buildIndex } from './src/lib/wiki/content-index.mjs';

const SITE = process.env.SITE_URL ?? 'https://updatetls.com';
const index = buildIndex();

/**
 * Multi-version family subgroups for topics that track multiple major releases.
 * Keeps existing URLs untouched while collapsing dense flat lists into clean
 * version-descending family folders (auto-expanded on the active doc by Starlight).
 */
const TOPIC_FAMILIES = {
	distros: [
		{ label: 'AlmaLinux', zh: 'AlmaLinux', ids: ['almalinux-10', 'almalinux-9', 'almalinux-8'] },
		{ label: 'Rocky Linux', zh: 'Rocky Linux', ids: ['rocky-linux-10', 'rocky-linux-9', 'rocky-linux-8'] },
		{ label: 'Red Hat Enterprise Linux', zh: 'Red Hat Enterprise Linux (RHEL)', ids: ['rhel-10', 'rhel-9', 'rhel-8'] },
		{ label: 'Oracle Linux', zh: 'Oracle Linux', ids: ['oracle-linux-9', 'oracle-linux-8'] },
		{ label: 'Debian', zh: 'Debian', ids: ['debian-13', 'debian-12', 'debian-11'] },
		{ label: 'Ubuntu', zh: 'Ubuntu', ids: ['ubuntu-26-04', 'ubuntu-24-04', 'ubuntu-22-04', 'ubuntu-20-04'] },
		{ label: 'Alpine Linux', zh: 'Alpine Linux', ids: ['alpine-3-24', 'alpine-3-22'] },
		{ label: 'openEuler', zh: 'openEuler (欧拉)', ids: ['openeuler-25-03', 'openeuler-24-03-lts'] },
		{ label: 'OpenAnolis', zh: 'OpenAnolis (龙蜥)', ids: ['openanolis-23', 'openanolis-8'] },
		{ label: 'Kylin', zh: 'Kylin (银河麒麟)', ids: ['kylin-v11', 'kylin-v10-sp3'] },
		{ label: 'UOS Server', zh: '统信 UOS Server', ids: ['uos-server-20'] },
	],
	libraries: [
		{ label: 'OpenSSL', zh: 'OpenSSL', ids: ['openssl-4-1', 'openssl-3-5'] },
	],
};

function buildTopicSidebarItems(topicId) {
	const topicEntries = index.entries
		.filter((e) => e.locale === 'en' && e.topic === topicId && e.id && !e.noindex)
		.sort((a, b) => a.title.localeCompare(b.title));
	const byId = new Map(topicEntries.map((e) => [e.id, e]));
	const families = TOPIC_FAMILIES[topicId];
	if (!families) {
		return [{ autogenerate: { directory: `docs/${topicId}` } }];
	}

	const grouped = new Set();
	const items = [];

	for (const fam of families) {
		const present = fam.ids.filter((id) => byId.has(id));
		if (present.length === 0) continue;
		for (const id of present) grouped.add(id);
		if (present.length === 1) {
			items.push({ slug: `docs/${topicId}/${present[0]}` });
		} else {
			items.push({
				label: fam.label,
				translations: { 'zh-Hans': fam.zh },
				collapsed: true,
				items: present.map((id) => ({ slug: `docs/${topicId}/${id}` })),
			});
		}
	}

	// Automatically append any single-version or newly added entries so nothing is ever hidden.
	for (const entry of topicEntries) {
		if (!grouped.has(entry.id)) {
			items.push({ slug: `docs/${topicId}/${entry.id}` });
		}
	}
	return items;
}

const topicGroups = index.taxonomy
	.filter((t) => index.entries.some((e) => e.topic === t.id && e.locale === 'en'))
	.map((t) => ({
		label: t.label.en,
		translations: { 'zh-Hans': t.label.zh },
		items: buildTopicSidebarItems(t.id),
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
				{ tag: 'meta', attrs: { property: 'og:image', content: `${SITE}/og-card.png` } },
				{ tag: 'meta', attrs: { property: 'og:image:width', content: '1200' } },
				{ tag: 'meta', attrs: { property: 'og:image:height', content: '630' } },
				{ tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
				{ tag: 'meta', attrs: { name: 'twitter:image', content: `${SITE}/og-card.png` } },
			],
			expressiveCode: {
				themes: ['github-dark-high-contrast'],
				styleOverrides: {
					borderRadius: '14px',
					codeBackground: '#141414',
					borderColor: 'rgba(255, 255, 255, 0.12)',
					frames: {
						editorActiveTabBackground: '#1c1e1b',
						editorActiveTabForeground: '#ffffff',
						editorTabBarBackground: '#191b18',
						terminalTitlebarBackground: '#191b18',
						terminalTitlebarBorderBottomColor: 'rgba(255, 255, 255, 0.09)',
						terminalTitlebarDotsForeground: '#9ca399',
						terminalTitlebarDotsOpacity: '0.85',
						terminalBackground: '#141414',
						tooltipSuccessBackground: '#a5fd02',
						tooltipSuccessForeground: '#111111',
					},
				},
			},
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
