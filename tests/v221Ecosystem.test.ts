import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { TOPIC_FAMILIES, findFamilyForEntry } from '../wiki/src/lib/wiki/families.mjs';
import { getAllPkgsWorkEntries, getPkgsWorkLinks, PKGS_WORK_ALLOWED_PREFIXES } from '../wiki/src/lib/wiki/external-links.mjs';
import { buildActionLinks } from '../wiki/src/lib/wiki/action-links.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

test('families.mjs only references real published wiki entries', () => {
  const docsRoot = path.join(ROOT, 'wiki/src/content/docs/en/docs');
  for (const [topic, groups] of Object.entries(TOPIC_FAMILIES)) {
    for (const g of groups) {
      for (const id of g.ids) {
        const file = path.join(docsRoot, topic, `${id}.md`);
        assert.ok(fs.existsSync(file), `Missing family member ${topic}/${id}.md`);
      }
    }
  }
  const debFam = findFamilyForEntry('distros', 'debian-12');
  assert.equal(debFam?.id, 'debian');
  const osslFam = findFamilyForEntry('libraries', 'openssl-3-5');
  assert.deepEqual(osslFam?.ids, ['openssl-4-1', 'openssl-3-5']);
});

test('external-links.mjs Pkgs.Work URLs use verified canonical prefixes without /zh/', () => {
  const entries = getAllPkgsWorkEntries();
  assert.ok(Object.keys(entries).length >= 18, 'expected >= 18 mapped distro/package entries');
  for (const [id, list] of Object.entries(entries)) {
    for (const item of list) {
      assert.ok(
        PKGS_WORK_ALLOWED_PREFIXES.some((p) => item.url.startsWith(p)),
        `Non-canonical pkgs.work URL for ${id}: ${item.url}`
      );
      assert.ok(!item.url.includes('/zh/'), `pkgs.work URL must not use 301 /zh/: ${item.url}`);
    }
  }
  const nginxZh = getPkgsWorkLinks('nginx', 'zh');
  assert.ok(nginxZh.length >= 1 && nginxZh[0].url === 'https://pkgs.work/packages/nginx');
});

test('action-links.mjs emits only whitelisted ?os=&service= links and flags fallback OS presets', () => {
  const tp = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/tls-policies.json'), 'utf8'));
  const rt = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/recipe-templates.json'), 'utf8'));
  const validOs = new Set(tp.osProfiles.map((o: { id: string }) => o.id));
  const validSvc = new Set(rt.services.map((s: { id: string }) => s.id));

  // Native preset (rhel-10)
  const rhel10 = buildActionLinks(
    { id: 'rhel-10', kind: 'distro', topic: 'distros', title: 'RHEL 10', generatorPreset: { os: 'rhel-10', service: 'nginx' } },
    'zh'
  );
  assert.ok(rhel10.length >= 2);
  assert.equal(rhel10[0].isFallbackOs, false);
  assert.ok(!rhel10[0].href.includes('stack='));

  // Cross-version fallback preset (ubuntu-20-04 -> ubuntu-2404)
  const u20 = buildActionLinks(
    { id: 'ubuntu-20-04', kind: 'distro', topic: 'distros', title: 'Ubuntu 20.04', generatorPreset: { os: 'ubuntu-2404', service: 'nginx' } },
    'en'
  );
  assert.equal(u20[0].isFallbackOs, true);
  assert.match(u20[0].label, /preset/i);

  // Verify every compiled matrix item with generatorPreset yields valid whitelisted params
  const matrix = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/pqc-matrix.json'), 'utf8'));
  for (const item of matrix.items) {
    const links = buildActionLinks({ id: item.slug, kind: item.category, topic: item.topic, title: item.name, generatorPreset: item.generatorPreset }, 'en');
    for (const l of links) {
      assert.ok(!l.href.includes('stack='), `Forbidden ?stack= in ${item.slug}: ${l.href}`);
      if (l.href.includes('/generator/?')) {
        const q = new URL(l.href, 'https://updatetls.com').searchParams;
        if (q.has('os')) assert.ok(validOs.has(q.get('os')!), `Unknown os "${q.get('os')}" for ${item.slug}`);
        if (q.has('service')) assert.ok(validSvc.has(q.get('service')!), `Unknown service "${q.get('service')}" for ${item.slug}`);
      }
    }
  }
});

test('llms.txt covers every published guide under wiki/src/content/docs/en/docs/guides/', () => {
  const guidesDir = path.join(ROOT, 'wiki/src/content/docs/en/docs/guides');
  const llmsSrc = fs.readFileSync(path.join(ROOT, 'src/pages/llms.txt.ts'), 'utf8');
  for (const file of fs.readdirSync(guidesDir)) {
    if (!file.endsWith('.md')) continue;
    const slug = file.replace(/\.md$/, '');
    assert.ok(
      llmsSrc.includes(`/en/docs/guides/${slug}/`) && llmsSrc.includes(`/zh/docs/guides/${slug}/`),
      `Guide "${slug}" must be registered in both EN and ZH inside src/pages/llms.txt.ts`
    );
  }
});

test('strict CSP regression guard: zero define:vars or is:inline executable scripts in src/', () => {
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) out.push(...walk(full));
      else if (ent.isFile() && ent.name.endsWith('.astro')) out.push(full);
    }
    return out;
  };
  for (const f of walk(path.join(ROOT, 'src'))) {
    const raw = fs.readFileSync(f, 'utf8');
    assert.ok(!/\bdefine:vars\b/.test(raw), `Found forbidden define:vars in ${path.relative(ROOT, f)}`);
    assert.ok(!/\bis:inline\b/.test(raw), `Found forbidden is:inline in ${path.relative(ROOT, f)}`);
  }
  const mw = fs.readFileSync(path.join(ROOT, 'src/middleware.ts'), 'utf8');
  assert.ok(!/script-src[^;\n]*'unsafe-inline'/.test(mw), 'script-src in middleware.ts must not contain unsafe-inline');
});
