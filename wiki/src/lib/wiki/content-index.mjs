// Build-time knowledge index for UpdateTLS Wiki (/en/docs/ & /zh/docs/).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import matter from 'gray-matter';
import YAML from 'yaml';
import { REVIEW_DAYS } from './vocab.mjs';

const ROOT = process.env.WIKI_ROOT
	? path.resolve(process.env.WIKI_ROOT)
	: path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const DOCS = path.join(ROOT, 'src/content/docs');
export const LOCALES = ['en', 'zh'];
export const DEFAULT_LOCALE = 'en';
const WIKILINK = /\[\[([^\]|#]+)(?:#([^\]|]+))?(?:\|([^\]]+))?\]\]/g;

function walk(dir) {
	if (!fs.existsSync(dir)) return [];
	return fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) => {
		const p = path.join(dir, d.name);
		return d.isDirectory() ? walk(p) : /\.mdx?$/.test(d.name) ? [p] : [];
	});
}

export const normalize = (s) => String(s).trim().toLowerCase().replace(/\s+/g, ' ');

/**
 * Returns a root-relative href under /<locale>/docs/...
 * `slug` may be '' / 'docs' / 'docs/glossary' / 'glossary' / 'libraries/openssl-3-5'.
 */
export function hrefFor(locale, slug = '') {
	const loc = LOCALES.includes(locale) ? locale : DEFAULT_LOCALE;
	const clean = String(slug).replace(/^\/+|\/+$/g, '').replace(/^docs\/?/, '');
	return clean === '' || clean === 'index' ? `/${loc}/docs/` : `/${loc}/docs/${clean}/`;
}

function parseFile(file) {
	const rel = path.relative(DOCS, file).split(path.sep).join('/');
	const [first, ...rest] = rel.split('/');
	const locale = LOCALES.includes(first) ? first : DEFAULT_LOCALE;
	const subPath = LOCALES.includes(first) ? rest.join('/') : rel;
	const pathSlug = subPath.replace(/\.mdx?$/, '').replace(/(^|\/)index$/, '') || 'docs';
	let parsed;
	try {
		parsed = matter(fs.readFileSync(file, 'utf8'));
	} catch (e) {
		return {
			file: rel,
			locale,
			slug: pathSlug,
			href: hrefFor(locale, pathSlug),
			parseError: `${e.reason ?? e.message}`,
			aliases: [],
			relations: [],
			sources: [],
			claims: [],
			outLinks: [],
			noindex: true,
			draft: true,
		};
	}
	const { data, content } = parsed;
	const prose = content.replace(/```[\s\S]*?```|`[^`]*`|<!--[\s\S]*?-->/g, '');
	const outLinks = [...prose.matchAll(WIKILINK)].map((m) => m[1].trim());
	const claims = [...prose.matchAll(/^:::claim(?:\{([^}]*)\})?/gm)].map((m) => ({
		level: m[1]?.match(/level=([\w-]+)/)?.[1],
		sources: (m[1]?.match(/source=([\w,-]+)/)?.[1] ?? '').split(',').filter(Boolean),
	}));

	return {
		file: rel,
		locale,
		slug: pathSlug,
		href: hrefFor(locale, pathSlug),
		id: data.id,
		title: data.title,
		kind: data.kind,
		evidence: data.evidence,
		pqcStatus: data.pqcStatus,
		verificationTier: data.verificationTier,
		minPqcVersion: data.minPqcVersion,
		defaultEnabledVersion: data.defaultEnabledVersion,
		productFamily: data.versionRanges?.productFamily ?? data.productFamily,
		versionRanges: data.versionRanges,
		generatorPreset: data.generatorPreset,
		summary: data.summary,
		status: data.status ?? 'draft',
		topic: data.topic,
		aliases: (data.aliases ?? []).map(String),
		relations: data.relations ?? [],
		sources: data.sources ?? [],
		lastReviewed: data.lastReviewed ? new Date(data.lastReviewed).toISOString().slice(0, 10) : undefined,
		draft: (data.status ?? 'draft') === 'draft',
		noindex: data.noindex === true || (data.status ?? 'draft') === 'draft',
		reviewEvery: data.reviewEvery,
		translatedFrom: data.translatedFrom ? new Date(data.translatedFrom).toISOString().slice(0, 10) : undefined,
		splash: data.template === 'splash',
		description: data.description,
		body: content,
		outLinks,
		claims,
	};
}

let cache;
let cacheKey;
let checkedAt = 0;
const RECHECK_MS = 500;

function changeKey(files) {
	return [...files, path.join(ROOT, 'data/sources.yml'), path.join(ROOT, 'data/taxonomy.yml')]
		.map((f) => `${f}:${fs.existsSync(f) ? fs.statSync(f).mtimeMs : 0}`)
		.join('|');
}

export function buildIndex({ fresh = false } = {}) {
	const now = Date.now();
	if (cache && !fresh && now - checkedAt < RECHECK_MS) return cache;
	checkedAt = now;
	const files = walk(DOCS);
	const key = changeKey(files);
	if (cache && !fresh && key === cacheKey) return cache;
	cacheKey = key;

	const entries = files.map(parseFile);
	const byKey = new Map();
	const lookup = new Map();
	const hrefsByLocale = new Map();

	for (const e of entries) {
		if (!hrefsByLocale.has(e.locale)) hrefsByLocale.set(e.locale, new Set());
		if (e.locale === DEFAULT_LOCALE || !e.draft) hrefsByLocale.get(e.locale).add(e.href);
		if (!e.id) continue;
		byKey.set(`${e.locale}:${e.id}`, e);
		for (const name of [e.id, e.title, ...e.aliases]) {
			if (!name) continue;
			const k = `${e.locale === DEFAULT_LOCALE ? '*' : e.locale}:${normalize(name)}`;
			if (!lookup.has(k)) lookup.set(k, new Set());
			lookup.get(k).add(e.id);
		}
	}

	const sourcesPath = path.join(ROOT, 'data/sources.yml');
	const taxonomyPath = path.join(ROOT, 'data/taxonomy.yml');
	const sourcesRaw = fs.existsSync(sourcesPath) ? (YAML.parse(fs.readFileSync(sourcesPath, 'utf8')) ?? {}) : {};
	const sources = sourcesRaw.sources ?? sourcesRaw;
	const taxonomyRaw = fs.existsSync(taxonomyPath) ? (YAML.parse(fs.readFileSync(taxonomyPath, 'utf8')) ?? []) : [];
	const taxonomy = Array.isArray(taxonomyRaw) ? taxonomyRaw : (taxonomyRaw.topics ?? []);

	cache = { entries, byKey, lookup, hrefsByLocale, sources, taxonomy };

	const incoming = new Map();
	const backlinks = new Map();
	for (const e of entries) {
		if (!e.id || e.locale !== DEFAULT_LOCALE) continue;
		for (const r of e.relations) {
			if (r.target === e.id) continue;
			if (!incoming.has(r.target)) incoming.set(r.target, []);
			incoming.get(r.target).push({ type: r.type, from: e.id });
		}
		for (const name of e.outLinks) {
			const ids = resolveName(name, DEFAULT_LOCALE, cache);
			if (ids.length !== 1 || ids[0] === e.id) continue;
			if (!backlinks.has(ids[0])) backlinks.set(ids[0], new Set());
			backlinks.get(ids[0]).add(e.id);
		}
	}
	cache.incoming = incoming;
	cache.backlinks = backlinks;

	cache.draftRedirects = new Map();
	for (const e of entries) {
		if (!e.id || !e.draft) continue;
		const en = e.locale === DEFAULT_LOCALE ? undefined : byKey.get(`${DEFAULT_LOCALE}:${e.id}`);
		cache.draftRedirects.set(e.href, en && !en.draft ? en.href : null);
	}
	return cache;
}

export function hasTranslation(id, locale, index = buildIndex()) {
	const e = index.byKey.get(`${locale}:${id}`);
	return Boolean(e) && (locale === DEFAULT_LOCALE || !e.draft);
}

export function getEntry(id, locale = DEFAULT_LOCALE, index = buildIndex()) {
	const own = index.byKey.get(`${locale}:${id}`);
	if (own && hasTranslation(id, locale, index)) return { entry: own, translated: true };
	const en = index.byKey.get(`${DEFAULT_LOCALE}:${id}`);
	return en ? { entry: en, translated: locale === DEFAULT_LOCALE } : undefined;
}

export function resolveName(name, locale, index = buildIndex()) {
	const n = normalize(name);
	const ids = new Set([...(index.lookup.get(`${locale}:${n}`) ?? []), ...(index.lookup.get(`*:${n}`) ?? [])]);
	return [...ids];
}

export function relationsOf(id, locale, index = buildIndex()) {
	const base = getEntry(id, DEFAULT_LOCALE, index)?.entry ?? getEntry(id, locale, index)?.entry;
	const outgoing = (base?.relations ?? []).map((r) => ({ type: r.type, direction: 'out', ...getEntry(r.target, locale, index) }));
	const incoming = (index.incoming.get(id) ?? []).map((r) => ({ type: r.type, direction: 'in', ...getEntry(r.from, locale, index) }));
	const backlinks = [...(index.backlinks.get(id) ?? [])].map((from) => getEntry(from, locale, index));
	return { outgoing: outgoing.filter((r) => r.entry), incoming: incoming.filter((r) => r.entry), backlinks: backlinks.filter((b) => b?.entry) };
}

export function translationLag(entry, index = buildIndex()) {
	if (!entry?.id || entry.locale === DEFAULT_LOCALE) return undefined;
	const en = index.byKey.get(`${DEFAULT_LOCALE}:${entry.id}`);
	if (!en?.lastReviewed) return undefined;
	return !entry.translatedFrom || en.lastReviewed > entry.translatedFrom ? { enReviewed: en.lastReviewed, enHref: en.href } : undefined;
}

export function overdueDays(entry, now = new Date()) {
	if (!entry.lastReviewed) return undefined;
	const limit = entry.reviewEvery ?? REVIEW_DAYS[entry.kind];
	const age = Math.floor((now - new Date(entry.lastReviewed)) / 86_400_000);
	return limit && age > limit ? age : undefined;
}

export const GENERATED_PAGES = ['docs/glossary', 'docs/graph'];
