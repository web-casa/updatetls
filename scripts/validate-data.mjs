#!/usr/bin/env node
// Deterministic schema & referential integrity check for monorepo data/ JSON files.
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const matrix = JSON.parse(fs.readFileSync(path.join(root, 'data/pqc-matrix.json'), 'utf8'));
const policies = JSON.parse(fs.readFileSync(path.join(root, 'data/tls-policies.json'), 'utf8'));

const validCats = new Set(['distro', 'library', 'webserver', 'ssh-proxy', 'runtime-db', 'edge-client']);
const validStatuses = new Set(['default', 'capable', 'partial', 'unsupported']);
const validTiers = new Set(['live_tested_ovh_pve', 'upstream_documented']);
const validOsIds = new Set(policies.osProfiles.map((o) => o.id));
const validServices = new Set(['nginx', 'caddy', 'apache-httpd', 'openssh', 'postgresql', 'haproxy', 'openlitespeed']);

if (!Array.isArray(matrix.items) || matrix.items.length < 40) {
  throw new Error(`Expected >= 40 matrix items, got ${matrix.items?.length}`);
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

// Enforce byte-identical parity between root data/*.json and Go MCP embedded copies
for (const file of ['pqc-matrix.json', 'tls-policies.json', 'standards.json']) {
  const srcBytes = fs.readFileSync(path.join(root, 'data', file));
  const embBytes = fs.readFileSync(path.join(root, 'engine/pkg/mcp/data', file));
  if (!srcBytes.equals(embBytes)) {
    throw new Error(`Embedded Go MCP copy engine/pkg/mcp/data/${file} is out of sync with data/${file}!`);
  }
}

console.log(
  `[OK] data/ validated: ${matrix.items.length} matrix entries (${matrix.items.filter((i) => i.verificationTier === 'live_tested_ovh_pve').length} live-tested), ${policies.policies.length} TLS policies, ${policies.osProfiles.length} OS profiles, ${standards.standards.length} standards (MCP embed parity verified).`
);
