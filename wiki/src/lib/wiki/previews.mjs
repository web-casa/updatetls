// Link previews: title, kind, evidence and short answer of every entry keyed by href.
import { buildIndex, getEntry, DEFAULT_LOCALE } from './content-index.mjs';
import { labels } from './vocab.mjs';

const MAX = 320;
const clip = (s) => (s && s.length > MAX ? `${s.slice(0, MAX).replace(/\s+\S*$/, '')}…` : s);

export function previews(locale, index = buildIndex()) {
	const out = {};
	for (const en of index.entries) {
		if (!en.id || en.locale !== DEFAULT_LOCALE || en.draft || en.splash) continue;
		const { entry } = getEntry(en.id, locale, index);
		const t = labels(entry.locale);
		out[entry.href] = {
			title: entry.title,
			kind: t.kind[entry.kind],
			evidence: entry.evidence,
			level: entry.evidence && t.evidence[entry.evidence],
			summary: clip(entry.summary ?? entry.description),
			lang: entry.locale === 'zh' ? 'zh-Hans' : 'en',
		};
	}
	return out;
}
