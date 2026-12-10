#!/usr/bin/env node
// Deterministic schema & referential integrity check for monorepo data/ JSON files.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

// Enforce Markdown KB -> JSON Single Source of Truth before validating derived JSONs.
execFileSync(process.execPath, [path.join(root, 'scripts/build-kb.mjs'), '--check'], { stdio: 'inherit' });
const matrix = JSON.parse(fs.readFileSync(path.join(root, 'data/pqc-matrix.json'), 'utf8'));
const policies = JSON.parse(fs.readFileSync(path.join(root, 'data/tls-policies.json'), 'utf8'));

const validCats = new Set(['distro', 'library', 'webserver', 'ssh-proxy', 'runtime-db', 'edge-client']);
const validStatuses = new Set(['default', 'capable', 'partial', 'unsupported']);
const validTiers = new Set(['live_tested_ovh_pve', 'live_tested_ci', 'upstream_documented']);
const validOsIds = new Set(policies.osProfiles.map((o) => o.id));
const validServices = new Set(['nginx', 'caddy', 'apache-httpd', 'openssh', 'postgresql', 'haproxy', 'openlitespeed']);

if (!Array.isArray(matrix.items) || matrix.items.length < 40) {
  throw new Error(`Expected >= 40 matrix items, got ${matrix.items?.length}`);
}

if (!matrix.humanVerifiedAt || !matrix.upstreamCheckedAt) {
  throw new Error('Missing Silastron-style top-level humanVerifiedAt / upstreamCheckedAt in data/pqc-matrix.json');
}

const slugs = new Set();
for (const item of matrix.items) {
  if (!item.slug || slugs.has(item.slug)) throw new Error(`Invalid or duplicate slug: ${item.slug}`);
  slugs.add(item.slug);
  if (!validCats.has(item.category)) throw new Error(`Invalid category on ${item.slug}: ${item.category}`);
  if (!validStatuses.has(item.status)) throw new Error(`Invalid status on ${item.slug}: ${item.status}`);
  if (!validTiers.has(item.verificationTier)) throw new Error(`Invalid verificationTier on ${item.slug}: ${item.verificationTier}`);
  if (!item.summary?.en || !item.summary?.zh) throw new Error(`Missing bilingual summary on ${item.slug}`);
  if (!item.gotcha?.en || !item.gotcha?.zh) throw new Error(`Missing bilingual gotcha on ${item.slug}`);
  if (!item.upgradePath?.en || !item.upgradePath?.zh) throw new Error(`Missing bilingual upgradePath on ${item.slug}`);
  if (!item.evidence?.url?.startsWith('https://')) throw new Error(`Invalid evidence URL on ${item.slug}`);
  if (!item.evidence?.humanVerifiedAt || !item.evidence?.upstreamCheckedAt) {
    throw new Error(`Missing dual verification timestamps on ${item.slug}`);
  }
  if (item.category === 'distro' && (!item.dimensions?.systemOpenSSL || !item.dimensions?.openSSH || !item.dimensions?.runtimeGoRust)) {
    throw new Error(`Missing multi-dimensional distro capabilities on ${item.slug}`);
  }
  if (item.generatorPreset) {
    if (!validOsIds.has(item.generatorPreset.os)) {
      throw new Error(`Unknown generatorPreset.os on ${item.slug}: ${item.generatorPreset.os}`);
    }
    if (!validServices.has(item.generatorPreset.service)) {
      throw new Error(`Unknown generatorPreset.service on ${item.slug}: ${item.generatorPreset.service}`);
    }
  }
}

if (!Array.isArray(policies.policies) || policies.policies.length !== 4) {
  throw new Error(`Expected 4 TLSRef-style policies, got ${policies.policies?.length}`);
}
if (!Array.isArray(policies.osProfiles) || policies.osProfiles.length < 10) {
  throw new Error(`Expected >= 10 OS profiles, got ${policies.osProfiles?.length}`);
}

const standards = JSON.parse(fs.readFileSync(path.join(root, 'data/standards.json'), 'utf8'));
if (!Array.isArray(standards.standards) || standards.standards.length < 5) {
  throw new Error(`Expected >= 5 tracked standards in data/standards.json, got ${standards.standards?.length}`);
}
for (const s of standards.standards) {
  if (!s.id || !s.authority || !s.effectiveDate || !s.title?.en || !s.title?.zh || !s.officialUrl?.startsWith('https://')) {
    throw new Error(`Invalid standard entry in data/standards.json: ${s.id}`);
  }
}

const cqrp = JSON.parse(fs.readFileSync(path.join(root, 'data/cqrp-cosigners.json'), 'utf8'));
if (!cqrp.version || !Array.isArray(cqrp.operators) || !Array.isArray(cqrp.issuers)) {
  throw new Error('Invalid data/cqrp-cosigners.json schema');
}

const verified = JSON.parse(fs.readFileSync(path.join(root, 'data/verified-recipes.json'), 'utf8'));
if (verified.schema !== 'updatetls.lab-verified.v1' || !Array.isArray(verified.entries)) {
  throw new Error('Invalid data/verified-recipes.json schema');
}
const validPolicyIds = new Set(policies.policies.map((p) => p.id));
for (const e of verified.entries) {
  if (!validOsIds.has(e.os)) throw new Error(`verified-recipes entry ${e.key} references unknown OS profile: ${e.os}`);
  if (!validServices.has(e.service)) throw new Error(`verified-recipes entry ${e.key} references unknown service: ${e.service}`);
  if (!validPolicyIds.has(e.policy)) throw new Error(`verified-recipes entry ${e.key} references unknown policy: ${e.policy}`);
  if (e.key !== `${e.os}|${e.service}|${e.policy}`) throw new Error(`verified-recipes key mismatch: ${e.key}`);
}

// Enforce byte-identical parity between root data/*.json and shared Go catalog embedded copies
for (const file of ['pqc-matrix.json', 'tls-policies.json', 'standards.json', 'verified-recipes.json']) {
  const srcBytes = fs.readFileSync(path.join(root, 'data', file));
  const embBytes = fs.readFileSync(path.join(root, 'engine/pkg/catalog/data', file));
  if (!srcBytes.equals(embBytes)) {
    throw new Error(`Embedded Go catalog copy engine/pkg/catalog/data/${file} is out of sync with data/${file}!`);
  }
}

console.log(
  `[OK] data/ validated: ${matrix.items.length} matrix entries (${matrix.items.filter((i) => i.verificationTier === 'live_tested_ovh_pve' || i.verificationTier === 'live_tested_ci').length} live-tested), ${policies.policies.length} TLS policies, ${policies.osProfiles.length} OS profiles, ${standards.standards.length} standards, ${verified.entries.length} Lab-verified recipes, CQRP v${cqrp.version} (${cqrp.operators.length} operators) — Go catalog embed parity verified.`
);
