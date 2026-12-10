// Plain-Markdown rendering of an entry for AI agents and scripts (.md twins).
import { getEntry, resolveName, buildIndex } from './content-index.mjs';
import { labels } from './vocab.mjs';

const WIKILINK = /\[\[([^\]|#]+)(?:#([^\]|]+))?(?:\|([^\]]+))?\]\]/g;
const FENCE = /(```[\s\S]*?```)/g;

export function toMarkdown(entry, site, index = buildIndex()) {
	const t = labels(entry.locale);
	const abs = (href) => new URL(href, site).href;
	const sourceLink = (id) => {
		const s = index.sources[id];
		if (!s) return id;
		return s.url ? `[${s.publisher}: ${s.title}](${s.url})` : `${s.publisher}: ${s.title} (${t.unpublished})`;
	};

	const transform = (text) =>
		text
			.replace(/^(import|export)\s.+$/gm, '')
			.replace(/^\s*<[A-Z][\w.]*[^>]*\/>\s*$/gm, '')
			.replace(/^:::claim\{([^}]*)\}\n([\s\S]*?)\n:::$/gm, (_, attrs, body) => {
				const level = attrs.match(/level=([\w-]+)/)?.[1];
				const sources = (attrs.match(/source=([\w,-]+)/)?.[1] ?? '').split(',').filter(Boolean);
				const lines = [
					`**${t.evidence[level] ?? level}:**`,
					...body.trim().split('\n'),
					...(sources.length ? ['', `${t.sources}: ${sources.map(sourceLink).join('; ')}`] : []),
				];
				return lines.map((l) => (l ? `> ${l}` : '>')).join('\n');
			})
			.replace(/^:::quote\n([\s\S]*?)\n:::$/gm, (_, body) => body.trim().split('\n').map((l) => `> ${l}`).join('\n'))
			.replace(/^:::(\w+)(?:\[([^\]]*)\])?\n([\s\S]*?)\n:::$/gm, (_, kind, title, body) =>
				[`**${title ?? kind}:**`, ...body.trim().split('\n')].map((l) => (l ? `> ${l}` : '>')).join('\n'),
			)
			.replace(WIKILINK, (raw, name, anchor, label) => {
				const ids = resolveName(name, entry.locale, index);
				if (ids.length !== 1) return label ?? name;
				const { entry: target, translated } = getEntry(ids[0], entry.locale, index);
				return `[${label ?? (translated ? target.title : `${target.title} (EN)`)}](${abs(target.href)}${anchor ? `#${anchor}` : ''})`;
			});

	const body = entry.body
		.split(FENCE)
		.map((part, i) => (i % 2 ? part : transform(part)))
		.join('')
		.replace(/\n{3,}/g, '\n\n')
		.trim();

	const meta = [
		`- URL: ${abs(entry.href)}`,
		entry.kind && `- ${t.kind[entry.kind] ?? entry.kind}${entry.evidence ? ` · ${t.evidence[entry.evidence]}` : ''}`,
		entry.pqcStatus && `- PQC Status: ${t.pqcStatus[entry.pqcStatus] ?? entry.pqcStatus}`,
		entry.minPqcVersion && `- Min PQC Version: ${entry.minPqcVersion}`,
		entry.defaultEnabledVersion && `- Default Enabled: ${entry.defaultEnabledVersion}`,
		entry.lastReviewed && `- ${t.reviewed}: ${entry.lastReviewed}`,
	].filter(Boolean);
	const sources = entry.sources.map((id) => `- ${sourceLink(id)}`);

	return [
		`# ${entry.title}`,
		'',
		...(entry.summary ? [`> ${entry.summary}`, ''] : entry.description ? [`> ${entry.description}`, ''] : []),
		...meta,
		'',
		body,
		...(sources.length ? ['', `## ${t.sources}`, '', ...sources] : []),
		'',
	].join('\n');
}

export const exportable = (index = buildIndex()) => index.entries.filter((e) => e.id && !e.noindex && !e.splash);
export const markdownHref = (href) => `${href.replace(/\/$/, '')}.md`;
