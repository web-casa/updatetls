import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  STATIC_SITEMAP_PATHS,
  buildLocaleSitemapEntries,
  escapeXml,
  getLatestSiteLastmod,
  renderSitemapIndexXml,
  renderUrlsetXml,
  resolveDocHrefForItem,
} from '../src/lib/seoSitemap.ts';

const ROOT = path.resolve(import.meta.dirname, '..');
const rawMatrix = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/pqc-matrix.json'), 'utf8')) as {
  items: Array<{ slug: string; docPath?: string; category: string; evidence?: { verifiedAt?: string } }>;
};

function listWikiContentRoutes(lang: 'en' | 'zh'): string[] {
  const baseDir = path.join(ROOT, 'wiki/src/content/docs', lang, 'docs');
  const routes: string[] = [];
  function walk(dir: string) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile() && /\.(?:md|mdx)$/.test(ent.name)) {
        const rel = path.relative(baseDir, full).replace(/\\/g, '/').replace(/\.(?:md|mdx)$/, '');
        if (rel === 'index') {
          routes.push(`https://updatetls.com/${lang}/docs/`);
        } else {
          routes.push(`https://updatetls.com/${lang}/docs/${rel}/`);
        }
      }
    }
  }
  walk(baseDir);
  return routes;
}

test('sitemap covers every published wiki content doc and matrix item with zero duplicates', () => {
  for (const lang of ['en', 'zh'] as const) {
    const entries = buildLocaleSitemapEntries('https://updatetls.com', lang, rawMatrix.items, resolveDocHrefForItem);
    const locs = entries.map((e) => e.loc);
    const unique = new Set(locs);
    assert.equal(unique.size, locs.length, `duplicate sitemap URLs for ${lang}`);
    assert.equal(entries.length, STATIC_SITEMAP_PATHS.length + rawMatrix.items.length);

    for (const wikiUrl of listWikiContentRoutes(lang)) {
      assert.ok(unique.has(wikiUrl), `wiki page missing from ${lang} sitemap: ${wikiUrl}`);
    }
  }
});

test('XML helpers properly escape special characters and omit unknown static lastmod', () => {
  assert.equal(escapeXml('https://example.com/?a=1&b=<2>'), 'https://example.com/?a=1&amp;b=&lt;2&gt;');
  const xml = renderUrlsetXml([
    { loc: 'https://updatetls.com/en/?a=1&b=2' },
    { loc: 'https://updatetls.com/en/docs/distros/debian-13/', lastmod: '2026-12-10' },
  ]);
  assert.ok(xml.includes('<url><loc>https://updatetls.com/en/?a=1&amp;b=2</loc></url>'));
  assert.ok(xml.includes('<url><loc>https://updatetls.com/en/docs/distros/debian-13/</loc><lastmod>2026-12-10</lastmod></url>'));

  const idxXml = renderSitemapIndexXml([{ loc: 'https://updatetls.com/sitemap-en.xml?v=1&x=2', lastmod: '2026-12-12' }]);
  assert.ok(idxXml.includes('<loc>https://updatetls.com/sitemap-en.xml?v=1&amp;x=2</loc>'));
});

test('site lastmod is a valid ISO date >= 2026-12-12', () => {
  const lastmod = getLatestSiteLastmod(rawMatrix.items);
  assert.match(lastmod, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(lastmod >= '2026-12-12', `expected lastmod >= 2026-12-12, got ${lastmod}`);
});

test('brand OG social card exists and is a valid PNG', () => {
  const ogPath = path.join(ROOT, 'public/og-card.png');
  assert.ok(fs.existsSync(ogPath), 'public/og-card.png must exist');
  const buf = fs.readFileSync(ogPath);
  assert.deepEqual([...buf.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(buf.length > 10_000, 'og-card.png should not be empty');
});

test('no stale 52-item count drift remains in nav, roadmap, or wiki index', () => {
  const files = [
    'src/data/megaNav.ts',
    'src/pages/[lang]/roadmap.astro',
    'wiki/src/content/docs/en/docs/index.mdx',
    'wiki/src/content/docs/zh/docs/index.mdx',
  ];
  for (const rel of files) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(!/\b52\s+(?:款|项|OS distros)/.test(text), `stale 52-item count found in ${rel}`);
  }
});

test('version parity across package.json, Go engine, README, layout, index JSON-LD, and probe.sh', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')) as { version: string };
  const ver = pkg.version;
  assert.match(ver, /^\d+\.\d+\.\d+$/);

  const checks: Array<[string, RegExp]> = [
    ['engine/pkg/probe/host_audit.go', new RegExp(`EngineVersion\\s*=\\s*"${ver.replace(/\./g, '\\.')}"`)],
    ['engine/cmd/updatetls/main.go', new RegExp(`version\\s*=\\s*"${ver.replace(/\./g, '\\.')}"`)],
    ['README.md', new RegExp(`v${ver.replace(/\./g, '\\.')}`)],
    ['src/pages/[lang]/index.astro', new RegExp(`softwareVersion:\\s*'${ver.replace(/\./g, '\\.')}'`)],
    ['src/layouts/AxnixLayout.astro', new RegExp(`v${ver.replace(/\./g, '\\.')}`)],
    ['public/probe.sh', new RegExp(`UPDATETLS_VERSION:-v${ver.replace(/\./g, '\\.')}`)],
  ];
  for (const [rel, re] of checks) {
    const text = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.match(text, re, `version ${ver} missing or mismatched in ${rel}`);
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.ok(!readme.includes('VER="v2.0.0"'), 'README must not reference stale v2.0.0');
  assert.ok(readme.includes('gh attestation verify'), 'README must document SLSA attestation verification');
  assert.ok(readme.includes('CycloneDX 1.7'), 'README must document CycloneDX 1.7');

  const c27 = fs.readFileSync(path.join(ROOT, 'src/pages/[lang]/chrome-2027.astro'), 'utf8');
  assert.ok(!c27.includes('到期自动续签'), 'chrome-2027.astro must not claim automatic renewal from public scan');
  assert.ok(!c27.includes('可能会自动切换'), 'chrome-2027.astro must not speculate CA auto-switching');
});

test('wiki SEO title builder injects PQC/TLS upgrade intent without redundant suffixes', async () => {
  const { buildWikiSeoTitle } = await import('../wiki/src/lib/wiki/seo-title.mjs');

  const nginxEn = buildWikiSeoTitle({ title: 'Nginx', topic: 'webservers', kind: 'webserver', locale: 'en' });
  assert.equal(nginxEn.fullTitle, 'Nginx Post-Quantum TLS (ML-KEM) Config & Upgrade | UpdateTLS');

  const nginxZh = buildWikiSeoTitle({ title: 'Nginx', topic: 'webservers', kind: 'webserver', locale: 'zh' });
  assert.equal(nginxZh.fullTitle, 'Nginx 后量子 TLS / SSL 配置与升级指南 | UpdateTLS');

  const pgEn = buildWikiSeoTitle({ title: 'PostgreSQL (TLS)', topic: 'runtimes-dbs', kind: 'runtime-db', locale: 'en' });
  assert.ok(!pgEn.fullTitle.includes('(TLS)'), 'should strip redundant (TLS) before appending Post-Quantum TLS 1.3');
  assert.match(pgEn.fullTitle, /PostgreSQL Post-Quantum TLS 1\.3/);

  const kylinEn = buildWikiSeoTitle({ title: 'Kylin Linux Advanced Server V11', topic: 'distros', kind: 'distro', locale: 'en' });
  assert.ok(kylinEn.fullTitle.length <= 72, `compact title for long distro name: ${kylinEn.fullTitle}`);

  const guideEn = buildWikiSeoTitle({ title: 'Nginx Post-Quantum TLS Troubleshooting: ML-KEM Errors & Fixes', topic: 'guides', kind: 'guide', locale: 'en' });
  assert.equal(guideEn.fullTitle, 'Nginx Post-Quantum TLS Troubleshooting: ML-KEM Errors & Fixes | UpdateTLS');

  const sshEn = buildWikiSeoTitle({ id: 'openssh', title: 'OpenSSH', topic: 'ssh-proxies', kind: 'ssh-proxy', locale: 'en' });
  assert.ok(!/\bTLS\b/.test(sshEn.fullTitle), 'OpenSSH title must not claim TLS');
  assert.match(sshEn.fullTitle, /KEX/);

  const ipsecZh = buildWikiSeoTitle({ id: 'strongswan', title: 'strongSwan (IPsec IKEv2)', topic: 'ssh-proxies', kind: 'ssh-proxy', locale: 'zh' });
  assert.ok(!/\bTLS\b/.test(ipsecZh.fullTitle), 'strongSwan title must not claim TLS');
});
