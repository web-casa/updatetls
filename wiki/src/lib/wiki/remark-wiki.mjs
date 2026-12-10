// remark plugin: [[id|label]] WikiLinks, :::claim containers, and responsive wiki tables.
import { visit, SKIP } from 'unist-util-visit';
import { buildIndex, getEntry, resolveName, DEFAULT_LOCALE, LOCALES } from './content-index.mjs';
import { labels, EVIDENCE } from './vocab.mjs';

const WIKILINK = /\[\[([^\]|#]+)(?:#([^\]|]+))?(?:\|([^\]]+))?\]\]/g;

function localeOf(file) {
	const m = String(file.path ?? '').match(/src\/content\/docs\/([^/]+)\//);
	return m && LOCALES.includes(m[1]) ? m[1] : DEFAULT_LOCALE;
}

export default function remarkWiki() {
	return (tree, file) => {
		const index = buildIndex();
		const locale = localeOf(file);
		const t = labels(locale);

		visit(tree, 'text', (node, i, parent) => {
			if (!parent || parent.type === 'link' || !node.value.includes('[[')) return;
			const out = [];
			let last = 0;
			for (const m of node.value.matchAll(WIKILINK)) {
				const [raw, name, anchor, label] = m;
				if (m.index > last) out.push({ type: 'text', value: node.value.slice(last, m.index) });
				last = m.index + raw.length;
				const ids = resolveName(name, locale, index);
				if (ids.length !== 1) {
					file.message(`${ids.length ? 'Ambiguous' : 'Unresolved'} WikiLink ${raw}${ids.length ? ` (${ids.join(', ')})` : ''}`);
					out.push({
						type: 'text',
						value: label ?? name,
						data: { hName: 'span', hProperties: { className: ['wikilink-missing'], title: t.notChecked } },
					});
					continue;
				}
				const { entry, translated } = getEntry(ids[0], locale, index);
				out.push({
					type: 'link',
					url: entry.href + (anchor ? `#${anchor}` : ''),
					data: {
						hProperties: {
							className: ['wikilink', translated ? '' : 'wikilink-fallback'].filter(Boolean),
							hrefLang: translated ? undefined : DEFAULT_LOCALE,
						},
					},
					children: [{ type: 'text', value: label ?? (translated ? entry.title : `${entry.title} (EN)`) }],
				});
			}
			if (!out.length) return;
			if (last < node.value.length) out.push({ type: 'text', value: node.value.slice(last) });
			parent.children.splice(i, 1, ...out);
			return [SKIP, i + out.length];
		});

		visit(tree, 'containerDirective', (node) => {
			if (node.name !== 'quote') return;
			node.data = { hName: 'aside', hProperties: { className: ['pull-quote'] } };
		});

		// :::claim{level=live_tested|official source=src-openssl-3-5} ... :::
		visit(tree, 'containerDirective', (node) => {
			if (node.name !== 'claim') return;
			const level = node.attributes?.level;
			if (!EVIDENCE.includes(level)) {
				file.fail(`:::claim needs level=${EVIDENCE.join('|')} (got "${level}")`, node);
			}
			const sourceIds = (node.attributes?.source ?? '').split(/[,\s]+/).filter(Boolean);
			const footer = sourceIds.map((sid) => {
				const s = index.sources[sid];
				if (!s) file.fail(`:::claim cites unknown source "${sid}"`, node);
				const label = sourceIds.length > 1 ? s.title : s.publisher;
				if (!s.url) return { type: 'emphasis', children: [{ type: 'text', value: `${label} (${t.unpublished})` }] };
				return {
					type: 'link',
					url: s.url,
					data: { hProperties: { rel: 'external noopener noreferrer', target: '_blank' } },
					children: [{ type: 'text', value: label }],
				};
			});
			node.data = {
				hName: 'aside',
				hProperties: {
					className: ['claim', `claim--${level}`],
					'aria-label': t.evidence[level],
				},
			};
			node.children = [
				...node.children,
				{
					type: 'paragraph',
					data: { hName: 'p', hProperties: { className: ['claim__source'] } },
					children: [
						{
							type: 'text',
							value: t.evidence[level],
							data: { hName: 'span', hProperties: { className: ['claim__level'] } },
						},
						...footer.flatMap((l) => [{ type: 'text', value: ' · ' }, l]),
					],
				},
			];
		});

		const text = (n) => n.value ?? (n.children ?? []).map(text).join('');
		visit(tree, 'table', (table) => {
			const [head, ...rows] = table.children;
			if (!head) return;
			const names = head.children.map(text);
			table.data = { hProperties: { className: ['wiki-table'] } };
			for (const row of rows) {
				row.children.forEach((cell, k) => {
					cell.data = { hProperties: { 'data-label': names[k] ?? '' } };
				});
			}
		});
	};
}
