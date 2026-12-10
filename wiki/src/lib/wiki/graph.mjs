// Deterministic build-time force-directed knowledge graph layout.
import { buildIndex, getEntry, resolveName, DEFAULT_LOCALE } from './content-index.mjs';

const inGraph = (e) =>
	e.id && e.locale === DEFAULT_LOCALE && !e.draft && !e.noindex && !e.splash && e.kind !== 'about' && e.status !== 'deprecated';

export function graphEdges(index = buildIndex()) {
	const nodes = index.entries.filter(inGraph);
	const ids = new Set(nodes.map((e) => e.id));
	const edges = new Map();
	const add = (a, b, type) => {
		if (a === b || !ids.has(a) || !ids.has(b)) return;
		const key = a < b ? `${a}|${b}` : `${b}|${a}`;
		const prev = edges.get(key);
		if (!prev || prev.type === 'link') edges.set(key, { source: a, target: b, type });
	};
	for (const e of nodes) {
		for (const r of e.relations) add(e.id, r.target, r.type);
		for (const name of e.outLinks) {
			const found = resolveName(name, DEFAULT_LOCALE, index);
			if (found.length === 1) add(e.id, found[0], 'link');
		}
	}
	return { nodes, edges: [...edges.values()] };
}

function unit(s, salt = 0) {
	let h = 2166136261 ^ salt;
	for (const c of s) h = Math.imul(h ^ c.codePointAt(0), 16777619);
	return ((h >>> 0) % 100000) / 100000;
}

export function layout(nodes, edges, topics, { iterations = 300 } = {}) {
	const n = nodes.length;
	const pos = new Map();
	if (!n) return pos;
	const k = Math.sqrt((1000 * 700) / n) * 0.9;
	const anchor = new Map(
		topics.map((t, i) => {
			const a = (2 * Math.PI * i) / Math.max(topics.length, 1);
			return [t, { x: Math.cos(a) * 320, y: Math.sin(a) * 220 }];
		}),
	);
	const P = nodes.map((e) => {
		const c = anchor.get(e.topic) ?? { x: 0, y: 0 };
		return { id: e.id, topic: e.topic, x: c.x + (unit(e.id) - 0.5) * 160, y: c.y + (unit(e.id, 1) - 0.5) * 160, dx: 0, dy: 0 };
	});
	const at = new Map(P.map((p, i) => [p.id, i]));
	const E = edges.map((e) => [at.get(e.source), at.get(e.target)]);
	let temp = 60;
	for (let it = 0; it < iterations; it++) {
		for (const p of P) p.dx = p.dy = 0;
		const cell = 2 * k;
		const grid = new Map();
		P.forEach((p, i) => {
			const key = `${Math.floor(p.x / cell)},${Math.floor(p.y / cell)}`;
			(grid.get(key) ?? grid.set(key, []).get(key)).push(i);
		});
		P.forEach((p, i) => {
			const gx = Math.floor(p.x / cell);
			const gy = Math.floor(p.y / cell);
			for (let ox = -1; ox <= 1; ox++) {
				for (let oy = -1; oy <= 1; oy++) {
					for (const j of grid.get(`${gx + ox},${gy + oy}`) ?? []) {
						if (j <= i) continue;
						const q = P[j];
						let dx = p.x - q.x;
						let dy = p.y - q.y;
						let d2 = dx * dx + dy * dy;
						if (d2 < 0.01) {
							dx = unit(p.id + q.id) - 0.5;
							dy = unit(q.id + p.id) - 0.5;
							d2 = 0.01;
						}
						if (d2 > cell * cell) continue;
						const f = (k * k) / d2;
						p.dx += dx * f;
						p.dy += dy * f;
						q.dx -= dx * f;
						q.dy -= dy * f;
					}
				}
			}
		});
		for (const [a, b] of E) {
			const p = P[a];
			const q = P[b];
			const dx = p.x - q.x;
			const dy = p.y - q.y;
			const d = Math.sqrt(dx * dx + dy * dy) || 0.1;
			const f = d / k;
			p.dx -= dx * f;
			p.dy -= dy * f;
			q.dx += dx * f;
			q.dy += dy * f;
		}
		for (const p of P) {
			const c = anchor.get(p.topic) ?? { x: 0, y: 0 };
			p.dx += (c.x - p.x) * 0.05 - p.x * 0.01;
			p.dy += (c.y - p.y) * 0.05 - p.y * 0.01;
			const d = Math.sqrt(p.dx * p.dx + p.dy * p.dy) || 1;
			const step = Math.min(d, temp);
			p.x += (p.dx / d) * step;
			p.y += (p.dy / d) * step;
		}
		temp = Math.max(1, temp * 0.985);
	}
	const xs = P.map((p) => p.x);
	const ys = P.map((p) => p.y);
	const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
	let sx = 900 / (x1 - x0 || 1);
	let sy = 620 / (y1 - y0 || 1);
	if (sx > sy * 1.5) sx = sy * 1.5;
	if (sy > sx * 1.5) sy = sx * 1.5;
	const ox = (1000 - (x1 - x0) * sx) / 2;
	const oy = (700 - (y1 - y0) * sy) / 2;
	for (const p of P) pos.set(p.id, { x: Math.round(ox + (p.x - x0) * sx), y: Math.round(oy + (p.y - y0) * sy) });
	return pos;
}

let cached;
export function siteGraph(locale, index = buildIndex()) {
	if (cached?.index !== index) {
		const { nodes, edges } = graphEdges(index);
		const topics = index.taxonomy.map((t) => t.id);
		const adjacent = new Map(nodes.map((e) => [e.id, []]));
		for (const e of edges) {
			adjacent.get(e.source).push(e);
			adjacent.get(e.target).push(e);
		}
		cached = { index, nodes, edges, adjacent, pos: layout(nodes, edges, topics), byLocale: new Map() };
	}
	const { nodes, edges, adjacent, pos, byLocale } = cached;
	if (!byLocale.has(locale)) {
		byLocale.set(locale, {
			nodes: nodes.map((e) => {
				const { entry, translated } = getEntry(e.id, locale, index);
				return {
					id: e.id,
					title: entry.title,
					href: entry.href,
					translated,
					topic: e.topic,
					kind: e.kind,
					degree: adjacent.get(e.id).length,
					...pos.get(e.id),
				};
			}),
			edges,
		});
	}
	return byLocale.get(locale);
}

const nodeIndex = new WeakMap();
const edgesOf = (id, locale, index) => (siteGraph(locale, index), cached.adjacent.get(id) ?? []);

export function localGraph(id, locale, { max = 16, size = 220 } = {}, index = buildIndex()) {
	const graph = siteGraph(locale, index);
	if (!nodeIndex.has(graph)) nodeIndex.set(graph, new Map(graph.nodes.map((n) => [n.id, n])));
	const byId = nodeIndex.get(graph);
	if (!byId.has(id)) return undefined;
	const near = edgesOf(id, locale, index).map((e) => (e.source === id ? e.target : e.source));
	const picked = near
		.map((n) => byId.get(n))
		.sort((a, b) => b.degree - a.degree || a.title.localeCompare(b.title))
		.slice(0, max);
	if (!picked.length) return undefined;
	const c = size / 2;
	const r = size / 2 - 18;
	const placed = [
		{ ...byId.get(id), x: c, y: c, center: true },
		...picked.map((n, i) => {
			const a = -Math.PI / 2 + (2 * Math.PI * i) / picked.length;
			return { ...n, x: Math.round(c + Math.cos(a) * r), y: Math.round(c + Math.sin(a) * r) };
		}),
	];
	const ids = new Set(placed.map((n) => n.id));
	const among = new Set(placed.flatMap((n) => edgesOf(n.id, locale, index)));
	return { size, nodes: placed, edges: [...among].filter((e) => ids.has(e.source) && ids.has(e.target)), more: near.length - picked.length };
}
