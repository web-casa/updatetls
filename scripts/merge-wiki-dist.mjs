#!/usr/bin/env node
/**
 * Merges the static Starlight wiki build (`wiki/dist`) into the main Astro Node
 * SSR client output (`dist/client`) using a strict allowlist, zero-collision
 * guarantees, and an automated broken-asset / broken-link gate.
 *
 * Allowed prefixes copied from wiki/dist -> dist/client:
 *   - en/docs/
 *   - zh/docs/
 *   - pagefind/
 *   - _wiki_astro/
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WIKI_DIST = path.join(ROOT, 'wiki/dist');
const CLIENT_DIST = path.join(ROOT, 'dist/client');
const ALLOWLIST_DIRS = ['en/docs', 'zh/docs', 'pagefind', '_wiki_astro'];
const SSR_FORBIDDEN_PREFIXES = ['/api/', '/_astro/', '/en/matrix/', '/zh/matrix/'];

function fail(msg) {
	console.error(`FAIL [merge-wiki-dist]: ${msg}`);
	process.exit(1);
}

function assertSafeWalk(rootDir, currentDir, files = []) {
	for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
		const full = path.join(currentDir, entry.name);
		const stat = fs.lstatSync(full);
		if (stat.isSymbolicLink()) {
			fail(`Refusing to copy symlink in wiki build: ${full}`);
		}
		const rel = path.relative(rootDir, full);
		if (rel.startsWith('..') || path.isAbsolute(rel)) {
			fail(`Path traversal detected: ${full}`);
		}
		if (stat.isDirectory()) {
			assertSafeWalk(rootDir, full, files);
		} else if (stat.isFile()) {
			files.push(rel);
		}
	}
	return files;
}

if (!fs.existsSync(WIKI_DIST)) {
	fail(`Missing ${WIKI_DIST}. Run "pnpm --filter updatetls-wiki build" first.`);
}
if (!fs.existsSync(CLIENT_DIST)) {
	fail(`Missing ${CLIENT_DIST}. Run "astro build" first.`);
}

let copiedCount = 0;

function assertNoSymlinkPath(baseDir, relPrefix) {
	if (!fs.existsSync(baseDir)) fail(`Missing base directory: ${baseDir}`);
	if (fs.lstatSync(baseDir).isSymbolicLink()) fail(`Refusing symlinked root: ${baseDir}`);
	let cur = baseDir;
	for (const seg of relPrefix.split('/').filter(Boolean)) {
		if (seg === '.' || seg === '..') fail(`Invalid path segment "${seg}" in "${relPrefix}"`);
		cur = path.join(cur, seg);
		if (fs.existsSync(cur) && fs.lstatSync(cur).isSymbolicLink()) {
			fail(`Refusing symlinked ancestor or root: ${cur}`);
		}
	}
}

for (const prefix of ALLOWLIST_DIRS) {
	assertNoSymlinkPath(WIKI_DIST, prefix);
	const srcBase = path.join(WIKI_DIST, prefix);
	if (!fs.existsSync(srcBase) || !fs.lstatSync(srcBase).isDirectory()) {
		fail(`Expected allowlisted wiki build directory missing or non-directory: ${srcBase}`);
	}
	assertNoSymlinkPath(CLIENT_DIST, prefix);
	const destBase = path.join(CLIENT_DIST, prefix);

	// Enforce Codex P1-5 collision guard: fail if destBase already exists before merge!
	if (fs.existsSync(destBase)) {
		fail(
			`Destination collision: ${destBase} already exists in dist/client before wiki merge! ` +
				`Main site and wiki namespaces must stay strictly disjoint.`,
		);
	}

	const relFiles = assertSafeWalk(srcBase, srcBase);
	for (const rel of relFiles) {
		const srcFile = path.join(srcBase, rel);
		const dstFile = path.join(destBase, rel);
		fs.mkdirSync(path.dirname(dstFile), { recursive: true });
		fs.copyFileSync(srcFile, dstFile);
		copiedCount++;
	}
}

// Post-merge verification: crawl all merged HTML pages under en/docs & zh/docs
// to guarantee:
//   1. Zero external Google Fonts requests
//   2. Zero broken local asset/internal doc links
//   3. Zero accidental SSR namespace collisions
const htmlFiles = [];
for (const loc of ['en/docs', 'zh/docs']) {
	const base = path.join(CLIENT_DIST, loc);
	for (const rel of assertSafeWalk(base, base)) {
		if (rel.endsWith('.html')) htmlFiles.push(path.join(base, rel));
	}
}

if (htmlFiles.length < 100) {
	fail(`Expected >= 100 merged wiki HTML pages, found ${htmlFiles.length}`);
}

const errors = [];
const ATTR_RE = /\b(?:href|src)="([^"]+)"/g;
const MAIN_SITE_ROUTES = new Set([
	'/en/',
	'/zh/',
	'/en/march-2027/',
	'/zh/march-2027/',
	'/en/ai-era-security/',
	'/zh/ai-era-security/',
	'/en/matrix/',
	'/zh/matrix/',
	'/en/generator/',
	'/zh/generator/',
	'/en/audit/',
	'/zh/audit/',
	'/en/gm/',
	'/zh/gm/',
	'/en/chrome-2027/',
	'/zh/chrome-2027/',
	'/en/certificate-readiness/',
	'/zh/certificate-readiness/',
	'/en/observatory/',
	'/zh/observatory/',
	'/en/benchmarks/',
	'/zh/benchmarks/',
	'/en/vendors/',
	'/zh/vendors/',
	'/en/roadmap/',
	'/zh/roadmap/',
	'/en/project/',
	'/zh/project/',
	'/en/fleet/',
	'/zh/fleet/',
	'/en/browser/',
	'/zh/browser/',
	'/favicon.svg',
	'/favicon.ico',
	'/probe.sh',
	'/sitemap-index.xml',
	'/robots.txt',
	'/llms.txt',
	'/feeds/standards.xml',
	'/feeds/standards.rss',
	'/feeds/standards.json',
	'/api/v1/matrix',
	'/api/v1/check-version',
	'/api/v1/policies',
	'/api/v1/browser-tls',
	'/api/v1/observatory',
	'/api/v1/benchmarks',
	'/api/v1/vendors',
	'/api/v1/badge',
]);

for (const file of htmlFiles) {
	const html = fs.readFileSync(file, 'utf8');
	const relPage = path.relative(CLIENT_DIST, file);

	if (/fonts\.googleapis\.com|fonts\.gstatic\.com/i.test(html)) {
		errors.push(`${relPage}: contains forbidden Google Fonts reference`);
	}
	if (html.includes('/_astro/')) {
		errors.push(`${relPage}: references main-site /_astro/ instead of isolated /_wiki_astro/`);
	}

	for (const m of html.matchAll(ATTR_RE)) {
		const raw = m[1];
		if (!raw || raw.startsWith('#') || raw.startsWith('mailto:') || raw.startsWith('javascript:') || /^https?:\/\//i.test(raw) || raw.startsWith('//') || raw.startsWith('data:')) {
			continue;
		}
		const clean = raw.split('#')[0].split('?')[0];
		if (!clean || MAIN_SITE_ROUTES.has(clean)) continue;
		if (SSR_FORBIDDEN_PREFIXES.some((p) => clean.startsWith(p))) {
			errors.push(`${relPage}: unexpected cross-namespace reference "${raw}"`);
			continue;
		}
		if (!clean.startsWith('/')) continue;

		// Verify static target exists in dist/client
		const candidate = path.join(CLIENT_DIST, clean.slice(1));
		const exists =
			(fs.existsSync(candidate) && fs.statSync(candidate).isFile()) ||
			(fs.existsSync(path.join(candidate, 'index.html')) && fs.statSync(path.join(candidate, 'index.html')).isFile());
		if (!exists) {
			errors.push(`${relPage}: broken local href/src "${raw}"`);
		}
	}
}

if (errors.length > 0) {
	console.error(`FAIL [merge-wiki-dist]: ${errors.length} integrity error(s):`);
	for (const e of errors.slice(0, 30)) console.error(`  - ${e}`);
	if (errors.length > 30) console.error(`  ... and ${errors.length - 30} more`);
	process.exit(1);
}

console.log(
	`OK [merge-wiki-dist]: merged ${copiedCount} files (${htmlFiles.length} wiki HTML pages + pagefind + _wiki_astro) into dist/client with 0 broken links and 0 collisions.`,
);
