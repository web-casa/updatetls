// A–Z glossary: every entry title and alias, grouped by initial letter (with ICU pinyin collation for Chinese).
import { buildIndex, getEntry, normalize, DEFAULT_LOCALE } from './content-index.mjs';

const PINYIN_BOUNDS = [
	['A', '阿'], ['B', '八'], ['C', '嚓'], ['D', '哒'], ['E', '妸'], ['F', '发'],
	['G', '旮'], ['H', '哈'], ['J', '讥'], ['K', '咔'], ['L', '垃'], ['M', '妈'],
	['N', '拏'], ['O', '噢'], ['P', '妑'], ['Q', '七'], ['R', '呥'], ['S', '仨'],
	['T', '他'], ['W', '穵'], ['X', '夕'], ['Y', '丫'], ['Z', '帀'],
];
const zhCollator = new Intl.Collator('zh-CN-u-co-pinyin', { sensitivity: 'base', numeric: true });
const enCollator = new Intl.Collator('en', { sensitivity: 'base', numeric: true });

export function initialOf(term) {
	const ch = term.replace(/^[^\p{L}\p{N}]+/u, '').charAt(0);
	if (/[A-Za-z]/.test(ch)) return ch.toUpperCase();
	if (/\p{Script=Han}/u.test(ch)) {
		let letter = '#';
		for (const [l, bound] of PINYIN_BOUNDS) if (zhCollator.compare(ch, bound) >= 0) letter = l;
		return letter;
	}
	return '#';
}

const memo = new WeakMap();

export function buildGlossary(locale = DEFAULT_LOCALE, index = buildIndex()) {
	if (!memo.has(index)) memo.set(index, new Map());
	const cached = memo.get(index);
	if (!cached.has(locale)) cached.set(locale, computeGlossary(locale, index));
	return cached.get(locale);
}

function computeGlossary(locale, index) {
	const collator = locale === DEFAULT_LOCALE ? enCollator : zhCollator;
	const items = [];
	for (const en of index.entries) {
		if (en.locale !== DEFAULT_LOCALE || !en.id || en.noindex || en.splash || ['hub', 'about'].includes(en.kind) || en.status === 'draft') continue;
		const { entry, translated } = getEntry(en.id, locale, index);
		const base = { id: en.id, href: entry.href, title: entry.title, translated, kind: en.kind, topic: en.topic };
		items.push({ ...base, term: entry.title, alias: false });
		const seen = new Set([normalize(entry.title)]);
		const names = translated && locale !== DEFAULT_LOCALE ? [...entry.aliases, en.title, ...en.aliases] : entry.aliases;
		for (const name of names) {
			if (seen.has(normalize(name))) continue;
			seen.add(normalize(name));
			items.push({ ...base, term: name, alias: true });
		}
	}
	items.sort((a, b) => collator.compare(a.term, b.term) || Number(a.alias) - Number(b.alias));
	const groups = new Map();
	for (const it of items) {
		const letter = initialOf(it.term);
		if (!groups.has(letter)) groups.set(letter, []);
		groups.get(letter).push(it);
	}
	return [...groups.entries()]
		.sort(([a], [b]) => (a === '#' ? 1 : b === '#' ? -1 : a.localeCompare(b)))
		.map(([letter, terms]) => ({ letter, terms }));
}
