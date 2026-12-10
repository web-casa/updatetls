// Extra search terms for Pagefind (CJK ICU word segments + bigrams + ASCII aliases).
const CJK = /[\u3400-\u9fff\uf900-\ufaff]/;
const segmenter = new Intl.Segmenter('zh', { granularity: 'word' });

export function searchTerms(names) {
	const out = new Set();
	for (const name of names.filter(Boolean)) {
		out.add(name);
		if (!CJK.test(name)) continue;
		for (const s of segmenter.segment(name)) if (s.isWordLike) out.add(s.segment);
		for (const run of name.match(/[\u3400-\u9fff\uf900-\ufaff]+/g) ?? []) {
			for (let i = 0; i + 2 <= run.length; i++) out.add(run.slice(i, i + 2));
		}
	}
	return [...out].join(' ');
}
