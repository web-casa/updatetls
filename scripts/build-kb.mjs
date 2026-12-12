#!/usr/bin/env node
// Authoritative UpdateTLS Knowledge Base validator & compiler.
// Source of Truth: wiki/src/content/docs/{en,zh}/docs/** + wiki/data/{taxonomy,sources}.yml
// Compiled artifacts: data/pqc-matrix.json + engine/pkg/catalog/data/pqc-matrix.json
//
// Usage:
//   node scripts/build-kb.mjs           # validate & compile JSON artifacts
//   node scripts/build-kb.mjs --check   # CI fail-closed regenerate-and-diff gate
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import matter from 'gray-matter';
import YAML from 'yaml';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WIKI_DIR = path.join(ROOT, 'wiki');
const DOCS_DIR = path.join(WIKI_DIR, 'src/content/docs');
const CHECK_ONLY = process.argv.includes('--check');
const STRICT_FRESHNESS = process.argv.includes('--strict-freshness');

const KNOWN_MAIN_ROUTES = new Set([
  '',
  'matrix',
  'generator',
  'audit',
  'project',
  'browser',
  'chrome-2027',
  'chrome-2027/leaf-vs-ca',
  'chrome-2027/check-chain',
  'certificate-readiness',
  'march-2027',
  'ai-era-security',
  'observatory',
  'benchmarks',
  'vendors',
  'gm',
  'fleet',
  'roadmap',
  'guides/nist-ir-8547',
  'docs',
  'docs/glossary',
  'docs/graph',
  'docs/methodology',
]);

const PKGS_WORK_VALID_PREFIXES = [
  'https://pkgs.work/packages/',
  'https://pkgs.work/distros/',
  'https://pkgs.work/compare/',
  'https://pkgs.work/install/',
  'https://pkgs.work/upgrade/',
  'https://pkgs.work/troubleshoot/',
  'https://pkgs.work/containers/',
];

function stripFences(md) {
  return String(md || '')
    .replace(/```[\s\S]*?```/g, '')
    .replace(/`[^`\n]*`/g, '')
    .replace(/<!--[\s\S]*?-->/g, '');
}

const VALID_SCHEMES = new Set(['semver', 'openssl', 'openssh', 'go', 'numeric']);
const VALID_RULE_STATES = new Set([
  'default_enabled',
  'capable',
  'possible_backport',
  'interim',
  'conditional',
  'unsupported',
  'unknown',
]);
const VALID_EVIDENCE_STATES = new Set(['capable', 'unknown', 'classical_only']);
const VALID_EVIDENCE_GRADES = new Set(['live_tested', 'official', 'observation', 'research']);
const VALID_RELATIONS = new Set(['related', 'prerequisite', 'compares-with', 'supersedes']);

const taxonomyDoc = YAML.parse(fs.readFileSync(path.join(WIKI_DIR, 'data/taxonomy.yml'), 'utf8'));
const sourcesDoc = YAML.parse(fs.readFileSync(path.join(WIKI_DIR, 'data/sources.yml'), 'utf8'));
const topicsById = new Map(taxonomyDoc.topics.map((t) => [t.id, t]));
const VALID_KINDS = new Set([
  'about',
  ...(taxonomyDoc.topics || []).map((t) => t.category).filter(Boolean),
]);
const sourcesById = sourcesDoc.sources || {};

function walkMarkdown(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkMarkdown(full));
    else if (ent.isFile() && ent.name.endsWith('.md')) out.push(full);
  }
  return out.sort();
}

function parseSimpleBound(v, scheme) {
  const s = String(v).trim();
  if (!s) return null;
  if (scheme === 'openssh') {
    const m = s.match(/^(\d+)\.(\d+)(?:p(\d+))?$/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3] || 0), 0];
  }
  if (scheme === 'openssl') {
    const m = s.match(/^(\d+)\.(\d+)\.(\d+)([a-z])?$/);
    if (!m) return null;
    const letter = m[4] ? m[4].charCodeAt(0) - 96 : 0;
    return [Number(m[1]), Number(m[2]), Number(m[3]), letter];
  }
  const m = s.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2] || 0), Number(m[3] || 0), Number(m[4] || 0)];
}

function cmpTuple(a, b) {
  for (let i = 0; i < 4; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

const errors = [];
const enFiles = walkMarkdown(path.join(DOCS_DIR, 'en/docs'));
const zhFiles = walkMarkdown(path.join(DOCS_DIR, 'zh/docs'));

const parseLocale = (files, locale) => {
  const byRel = new Map();
  const byId = new Map();
  for (const file of files) {
    const rel = path.relative(path.join(DOCS_DIR, locale, 'docs'), file).replace(/\\/g, '/');
    const raw = fs.readFileSync(file, 'utf8');
    const parsed = matter(raw);
    const fm = parsed.data || {};
    if (!fm.id) {
      errors.push(`[${locale}] ${rel}: missing frontmatter id`);
      continue;
    }
    const descStr = typeof fm.description === 'string' ? fm.description.trim() : '';
    if (!descStr) {
      errors.push(`[${locale}] ${rel}: missing or empty frontmatter description`);
    } else if (descStr.length >= 175 && !/[.。!！)）`]$/.test(descStr)) {
      errors.push(`[${locale}] ${rel}: description appears mid-word truncated (${descStr.length} chars, ends with "${descStr.slice(-16)}")`);
    }
    if (byId.has(fm.id)) {
      errors.push(`[${locale}] duplicate id "${fm.id}" in ${rel} and ${byId.get(fm.id).rel}`);
      continue;
    }
    const segs = rel.split('/');
    const dirTopic = segs.length > 1 ? segs[0] : null;
    if (!VALID_KINDS.has(fm.kind)) {
      errors.push(`[${locale}] ${rel}: invalid kind "${fm.kind}"`);
    }
    if (fm.kind !== 'about') {
      if (!fm.topic || !topicsById.has(fm.topic)) {
        errors.push(`[${locale}] ${rel}: unknown topic "${fm.topic}"`);
      } else if (dirTopic !== fm.topic) {
        errors.push(`[${locale}] ${rel}: directory "${dirTopic}" does not match frontmatter topic "${fm.topic}"`);
      }
      if (!Array.isArray(fm.sources) || fm.sources.length === 0) {
        errors.push(`[${locale}] ${rel}: non-about entry must cite at least one source in frontmatter sources`);
      }
    }
    if (!VALID_EVIDENCE_GRADES.has(fm.evidence)) {
      errors.push(`[${locale}] ${rel}: invalid evidence grade "${fm.evidence}"`);
    }
    for (const sid of fm.sources || []) {
      if (!sourcesById[sid]) errors.push(`[${locale}] ${rel}: unknown source "${sid}"`);
    }
    // Validate :::claim blocks
    for (const m of parsed.content.matchAll(/:::claim\{([^}]*)\}/g)) {
      const attrs = Object.fromEntries(
        Array.from(m[1].matchAll(/(\w+)=([^\s]+)/g)).map((a) => [a[1], a[2]])
      );
      if (!VALID_EVIDENCE_GRADES.has(attrs.level)) {
        errors.push(`[${locale}] ${rel}: :::claim invalid level "${attrs.level}"`);
      }
      for (const sid of (attrs.source || '').split(',').filter(Boolean)) {
        if (!sourcesById[sid]) errors.push(`[${locale}] ${rel}: :::claim cites unknown source "${sid}"`);
      }
    }
    const rec = { rel, file, fm, body: parsed.content };
    byRel.set(rel, rec);
    byId.set(fm.id, rec);
  }
  return { byRel, byId };
};

const en = parseLocale(enFiles, 'en');
const zh = parseLocale(zhFiles, 'zh');

// 1:1 EN/ZH parity & cross-file relations/wikilinks validation
for (const [rel, enRec] of en.byRel) {
  const zhRec = zh.byRel.get(rel);
  if (!zhRec) {
    errors.push(`[parity] missing zh translation for ${rel}`);
    continue;
  }
  if (zhRec.fm.id !== enRec.fm.id) {
    errors.push(`[parity] id mismatch on ${rel}: en=${enRec.fm.id}, zh=${zhRec.fm.id}`);
  }
  if (zhRec.fm.kind !== enRec.fm.kind) {
    errors.push(`[parity] kind mismatch on ${rel}: en=${enRec.fm.kind}, zh=${zhRec.fm.kind}`);
  }
  if (zhRec.fm.topic !== enRec.fm.topic) {
    errors.push(`[parity] topic mismatch on ${rel}: en=${enRec.fm.topic}, zh=${zhRec.fm.topic}`);
  }
}
for (const [rel] of zh.byRel) {
  if (!en.byRel.has(rel)) {
    errors.push(`[parity] extra zh file with no en counterpart: ${rel}`);
  }
}

const warnings = [];
const nowMs = Date.now();
const staleSourceUsage = new Map();

for (const [locale, set] of [['en', en], ['zh', zh]]) {
  const validDocPaths = new Set();
  for (const rel of set.byRel.keys()) {
    const clean = rel.replace(/\.md$/, '');
    validDocPaths.add(`docs/${clean}`);
    validDocPaths.add(`docs/${clean}.md`);
  }

  for (const rec of set.byRel.values()) {
    for (const r of rec.fm.relations || []) {
      if (!VALID_RELATIONS.has(r.type)) errors.push(`[${locale}] ${rec.rel}: invalid relation type "${r.type}"`);
      if (!set.byId.has(r.target)) errors.push(`[${locale}] ${rec.rel}: relation target "${r.target}" not found`);
    }

    const prose = stripFences(rec.body);
    for (const m of prose.matchAll(/\[\[([^\]|#]+)(?:#[^\]|]+)?(?:\|[^\]]+)?\]\]/g)) {
      const target = m[1].trim();
      if (!set.byId.has(target)) {
        errors.push(`[${locale}] ${rec.rel}: unresolved WikiLink [[${target}]]`);
      }
    }

    // Fence-aware Markdown link validation (internal paths, legacy ?stack= guard, pkgs.work prefix guard)
    for (const m of prose.matchAll(/\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
      const href = m[1].trim();
      if (href.startsWith('https://pkgs.work/')) {
        if (!PKGS_WORK_VALID_PREFIXES.some((p) => href.startsWith(p))) {
          errors.push(`[${locale}] ${rec.rel}: non-canonical pkgs.work link "${href}"`);
        }
        continue;
      }
      if (!href.startsWith('/en/') && !href.startsWith('/zh/')) continue;
      if (href.includes('/generator/') && /[?&]stack=/.test(href)) {
        errors.push(`[${locale}] ${rec.rel}: deprecated generator query param "?stack=" in "${href}" (use "?service=")`);
      }
      const noHashQuery = href.split('#')[0].split('?')[0];
      const sub = noHashQuery.replace(/^\/(?:en|zh)\//, '').replace(/\/+$/, '');
      if (!KNOWN_MAIN_ROUTES.has(sub) && !validDocPaths.has(sub) && !sub.startsWith('vendors/') && !sub.startsWith('matrix/')) {
        errors.push(`[${locale}] ${rec.rel}: broken internal link "${href}"`);
      }
    }

    // Freshness check (lastReviewed + reviewEvery; strict only when --strict-freshness is passed)
    if (locale === 'en' && rec.fm.lastReviewed) {
      const revDate = rec.fm.lastReviewed instanceof Date
        ? rec.fm.lastReviewed
        : new Date(String(rec.fm.lastReviewed));
      const reviewEveryDays = Number(rec.fm.reviewEvery || 180);
      if (!Number.isNaN(revDate.getTime())) {
        const ageDays = Math.floor((nowMs - revDate.getTime()) / 86400000);
        if (ageDays > reviewEveryDays) {
          const msg = `[freshness] ${rec.rel}: lastReviewed is ${ageDays}d old (threshold ${reviewEveryDays}d)`;
          if (STRICT_FRESHNESS) errors.push(msg);
          else warnings.push(msg);
        }
      }
    }
    if (locale === 'en') {
      for (const sid of rec.fm.sources || []) {
        const src = sourcesById[sid];
        if (!src?.verifiedAt) continue;
        const vd = src.verifiedAt instanceof Date ? src.verifiedAt : new Date(String(src.verifiedAt));
        if (!Number.isNaN(vd.getTime()) && Math.floor((nowMs - vd.getTime()) / 86400000) > 180) {
          staleSourceUsage.set(sid, (staleSourceUsage.get(sid) || 0) + 1);
        }
      }
    }
  }
}

for (const [sid, count] of staleSourceUsage.entries()) {
  warnings.push(`[freshness] source "${sid}" verifiedAt > 180d old (referenced by ${count} entries)`);
}
if (warnings.length > 0) {
  console.warn(`[WARN] KB freshness report (${warnings.length} item(s)):`);
  for (const w of warnings.slice(0, 10)) console.warn(`  - ${w}`);
}

// Validate versionRanges single-owner family uniqueness & rule sanity (Codex P1-3 & P2-11)
const pkgOwner = new Map();
const aliasOwner = new Map();
const ruleIdSet = new Set();

for (const rec of en.byRel.values()) {
  const vr = rec.fm.versionRanges;
  if (!vr) continue;
  if (vr.delegatesTo) {
    if (!en.byId.has(vr.delegatesTo)) {
      errors.push(`[versionRanges] ${rec.fm.id}: delegatesTo unknown id "${vr.delegatesTo}"`);
    }
    continue;
  }
  if (!vr.productFamily) errors.push(`[versionRanges] ${rec.fm.id}: missing productFamily`);
  if (!VALID_SCHEMES.has(vr.scheme)) errors.push(`[versionRanges] ${rec.fm.id}: invalid scheme "${vr.scheme}"`);
  for (const p of [...(vr.packages || []), ...(vr.legacyPackages || [])]) {
    const k = String(p).toLowerCase();
    if (pkgOwner.has(k)) {
      errors.push(`[versionRanges] duplicate package "${k}" owned by both ${pkgOwner.get(k)} and ${rec.fm.id}`);
    }
    pkgOwner.set(k, rec.fm.id);
  }
  for (const a of vr.aliases || []) {
    const k = String(a).toLowerCase();
    if (aliasOwner.has(k)) {
      errors.push(`[versionRanges] duplicate alias "${k}" owned by both ${aliasOwner.get(k)} and ${rec.fm.id}`);
    }
    aliasOwner.set(k, rec.fm.id);
  }
  if (!Array.isArray(vr.rules) || vr.rules.length === 0) {
    errors.push(`[versionRanges] ${rec.fm.id}: rules must be a non-empty array`);
    continue;
  }
  let sawUnconditionalCatchAll = false;
  for (const rule of vr.rules) {
    if (sawUnconditionalCatchAll) {
      errors.push(`[versionRanges] ${rec.fm.id}: unreachable rule "${rule.id}" after unconditional catch-all`);
    }
    if (!rule.id || ruleIdSet.has(rule.id)) {
      errors.push(`[versionRanges] ${rec.fm.id}: missing or duplicate rule id "${rule.id}"`);
    }
    ruleIdSet.add(rule.id);
    if (!VALID_RULE_STATES.has(rule.state)) {
      errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: invalid state "${rule.state}"`);
    }
    if (!VALID_EVIDENCE_STATES.has(rule.evidenceState)) {
      errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: invalid evidenceState "${rule.evidenceState}"`);
    }
    if (rule.articleSlug && !en.byId.has(rule.articleSlug)) {
      errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: unknown articleSlug "${rule.articleSlug}"`);
    }
    let minT = null;
    let maxT = null;
    if (rule.min !== undefined && rule.min !== '') {
      minT = parseSimpleBound(rule.min, vr.scheme);
      if (!minT) errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: unparseable min "${rule.min}"`);
    }
    if (rule.maxExclusive !== undefined && rule.maxExclusive !== '') {
      maxT = parseSimpleBound(rule.maxExclusive, vr.scheme);
      if (!maxT) errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: unparseable maxExclusive "${rule.maxExclusive}"`);
    }
    if (minT && maxT && cmpTuple(minT, maxT) >= 0) {
      errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: min "${rule.min}" >= maxExclusive "${rule.maxExclusive}"`);
    }
    if (rule.packageMatch !== undefined) {
      if (!Array.isArray(rule.packageMatch) || rule.packageMatch.length === 0) {
        errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: packageMatch must be a non-empty array when set`);
      } else {
        const declared = new Set(
          [rec.fm.id, vr.productFamily, ...(vr.packages || []), ...(vr.aliases || [])]
            .filter(Boolean)
            .map((x) => String(x).toLowerCase())
        );
        for (const pm of rule.packageMatch) {
          if (!declared.has(String(pm).toLowerCase())) {
            errors.push(`[versionRanges] ${rec.fm.id}/${rule.id}: packageMatch "${pm}" not declared in packages/aliases`);
          }
        }
      }
    }
    if (!rule.min && !rule.maxExclusive && !(rule.distroMatch && rule.distroMatch.length) && !(rule.packageMatch && rule.packageMatch.length)) {
      sawUnconditionalCatchAll = true;
    }
  }
}

if (errors.length > 0) {
  console.error(`[FAIL] Knowledge base validation failed with ${errors.length} error(s):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

// Compile deterministic, 100%-backward-compatible pqc-matrix.json
const existingPath = path.join(ROOT, 'data/pqc-matrix.json');
const existing = fs.existsSync(existingPath) ? JSON.parse(fs.readFileSync(existingPath, 'utf8')) : { items: [] };
const existingOrder = new Map((existing.items || []).map((it, idx) => [it.slug, idx]));

const compiledItems = [];
for (const enRec of en.byRel.values()) {
  if (enRec.fm.kind === 'about' || enRec.fm.kind === 'guide') continue;
  const zhRec = zh.byRel.get(enRec.rel);
  const fm = enRec.fm;
  const zfm = zhRec.fm;
  const primarySrcId = (fm.sources || [])[0];
  const primarySrc = sourcesById[primarySrcId];

  // Auto-project backward-compatible legacy packageRules strictly from canonical versionRanges (zero hardcoding — Codex P2-8)
  let legacyPackageRules;
  if (fm.versionRanges && Array.isArray(fm.versionRanges.packages) && fm.versionRanges.packages.length > 0 && Array.isArray(fm.versionRanges.rules)) {
    const parseMajMin = (v) => {
      const m = String(v || '').match(/^(\d+)\.(\d+)/);
      return m ? [Number(m[1]), Number(m[2])] : null;
    };
    const pqcRules = fm.versionRanges.rules
      .filter((r) => (r.state === 'default_enabled' || r.state === 'capable') && parseMajMin(r.min))
      .map((r) => ({ rule: r, mm: parseMajMin(r.min) }))
      .sort((a, b) => a.mm[0] - b.mm[0] || a.mm[1] - b.mm[1]);
    const interimRule = fm.versionRanges.rules.find((r) => r.state === 'interim' && parseMajMin(r.min));
    const belowRule = fm.versionRanges.rules.find((r) => r.state === 'unsupported');
    if (pqcRules.length > 0 && (fm.id === 'openssl-3-5' || fm.id === 'openssh')) {
      const lowest = pqcRules[0];
      legacyPackageRules = {
        packages: fm.versionRanges.packages,
        pqcMinMajor: lowest.mm[0],
        pqcMinMinor: lowest.mm[1],
        pqcAlgorithms: lowest.rule.algorithms || [],
        pqcLabel: lowest.rule.label,
        ...(interimRule
          ? {
              interimMinMajor: parseMajMin(interimRule.min)[0],
              interimMinMinor: parseMajMin(interimRule.min)[1],
              interimAlgorithms: interimRule.algorithms || [],
              interimLabel: interimRule.label,
            }
          : {}),
        belowLabel: belowRule ? belowRule.label : 'Below minimum PQC version',
        ...(fm.versionRanges.legacyPackages?.length
          ? {
              legacyPackages: fm.versionRanges.legacyPackages,
              legacyLabel: fm.versionRanges.legacyLabel || 'Legacy package (Unsupported)',
            }
          : {}),
      };
    }
  }

  const fmtDate = (d, fieldName) => {
    if (d == null || d === '') {
      throw new Error(`[build-kb] ${fm.id}: missing required date field ${fieldName}`);
    }
    const out = d instanceof Date ? d.toISOString().slice(0, 10) : String(d).trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(out)) {
      throw new Error(`[build-kb] ${fm.id}: invalid ISO date for ${fieldName}: "${out}"`);
    }
    return out;
  };

  const entry = {
    slug: fm.id,
    name: fm.title,
    category: fm.kind,
    topic: fm.topic,
    docPath: `/docs/${fm.topic}/${fm.id}/`,
    status: fm.pqcStatus,
    verificationTier: fm.verificationTier,
    runtimeTestRequired: Boolean(fm.runtimeTestRequired),
    minPqcVersion: fm.minPqcVersion,
    defaultEnabledVersion: fm.defaultEnabledVersion,
    capabilities: fm.capabilities,
    ...(fm.dimensions ? { dimensions: fm.dimensions } : {}),
    summary: { en: fm.summary, zh: zfm.summary },
    gotcha: { en: fm.gotcha, zh: zfm.gotcha },
    upgradePath: { en: fm.upgradePath, zh: zfm.upgradePath },
    verifyCommand: fm.verifyCommand,
    ...(fm.distroRows ? { distroRows: fm.distroRows } : {}),
    ...(fm.generatorPreset ? { generatorPreset: fm.generatorPreset } : {}),
    evidence: {
      source: primarySrc.title,
      url: primarySrc.url,
      verifiedAt: fmtDate(primarySrc.verifiedAt || fm.lastReviewed),
      humanVerifiedAt: fmtDate(fm.lastReviewed),
      upstreamCheckedAt: fmtDate(fm.upstreamCheckedAt || fm.lastReviewed),
    },
    ...(fm.identifiers ? { identifiers: fm.identifiers } : {}),
    ...(fm.versionCommand ? { versionCommand: fm.versionCommand } : {}),
    ...(legacyPackageRules ? { packageRules: legacyPackageRules } : {}),
    ...(fm.versionRanges ? { versionRanges: fm.versionRanges } : {}),
    relations: fm.relations || [],
    sources: fm.sources || [],
  };
  compiledItems.push(entry);
}

compiledItems.sort((a, b) => {
  const oa = existingOrder.has(a.slug) ? existingOrder.get(a.slug) : 9999;
  const ob = existingOrder.has(b.slug) ? existingOrder.get(b.slug) : 9999;
  if (oa !== ob) return oa - ob;
  return a.slug.localeCompare(b.slug);
});

const outDoc = {
  schema: 'updatetls.pqc-data.v2',
  dataVersion: '2026.12.12',
  updatedAt: '2026-12-12',
  humanVerifiedAt: '2026-12-12',
  upstreamCheckedAt: '2026-12-12',
  versioningNote:
    'Compiled deterministically from wiki/src/content/docs/{en,zh}/docs/ Markdown sources + wiki/data/{taxonomy,sources}.yml. Single source of truth for Go CLI/probe, MCP server, REST API, and Starlight Wiki.',
  items: compiledItems,
};

const serialized = JSON.stringify(outDoc, null, 2) + '\n';
const targets = [
  path.join(ROOT, 'data/pqc-matrix.json'),
  path.join(ROOT, 'engine/pkg/catalog/data/pqc-matrix.json'),
];

if (CHECK_ONLY) {
  for (const t of targets) {
    const cur = fs.existsSync(t) ? fs.readFileSync(t, 'utf8') : '';
    if (cur !== serialized) {
      console.error(`[FAIL] ${path.relative(ROOT, t)} is out of sync with wiki/src/content/docs/. Run: node scripts/build-kb.mjs`);
      process.exit(1);
    }
  }
  console.log(`[OK] KB validated (${compiledItems.length} bilingual entries, ${pkgOwner.size} tracked packages, ${aliasOwner.size} aliases, ${ruleIdSet.size} version rules) and compiled JSON artifacts are byte-identical.`);
} else {
  for (const t of targets) {
    fs.writeFileSync(t, serialized, 'utf8');
  }
  console.log(`[OK] Compiled ${compiledItems.length} bilingual Wiki entries (${pkgOwner.size} packages, ${aliasOwner.size} aliases, ${ruleIdSet.size} version rules) -> data/pqc-matrix.json & engine/pkg/catalog/data/pqc-matrix.json.`);
}
