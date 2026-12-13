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
const recipeTemplates = JSON.parse(fs.readFileSync(path.join(root, 'data/recipe-templates.json'), 'utf8'));

const validCats = new Set(['distro', 'library', 'webserver', 'ssh-proxy', 'runtime-db', 'edge-client']);
const validStatuses = new Set(['default', 'capable', 'partial', 'unsupported']);
const validTiers = new Set(['live_tested_ovh_pve', 'live_tested_ci', 'upstream_documented']);
const validCapStates = new Set(['supported', 'interim', 'unsupported', 'unknown']);
const validCheckStatuses = new Set(['pass', 'fail', 'not_run', 'not_applicable']);
const validOsIds = new Set(policies.osProfiles.map((o) => o.id));
const validServices = new Set(recipeTemplates.services.map((s) => s.id));
const validPolicyIds = new Set(policies.policies.map((p) => p.id));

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

// Validate data/tls-policies.json contract (4 international + 3 GM/T tracks = 7 policies)
if (!Array.isArray(policies.policies) || policies.policies.length !== 7) {
  throw new Error(`Expected 7 policies (4 international + 3 GM/T), got ${policies.policies?.length}`);
}
const validTracks = new Set(['international', 'gm']);
for (const p of policies.policies) {
  if (!validTracks.has(p.track)) {
    throw new Error(`Policy ${p.id} has invalid track: ${p.track}`);
  }
  for (const field of [
    'id', 'badge', 'nginxProtocols', 'apacheProtocols', 'haproxyMinVer',
    'caddyProtocols', 'olsSslProtocol', 'pgMinProtocol', 'traefikMinVersion',
    'envoyMinVersion', 'openssl35Groups', 'openssl30Groups', 'sshKexModern',
    'sshKexInterim', 'sshKexClassical', 'pg18Groups',
  ]) {
    if (typeof p[field] !== 'string' || !p[field]) {
      throw new Error(`Policy ${p.id} missing required string field ${field}`);
    }
  }
  if (!Array.isArray(p.traefikCurves) || p.traefikCurves.length === 0) {
    throw new Error(`Policy ${p.id} missing traefikCurves`);
  }
  if (!Array.isArray(p.envoyCurves) || p.envoyCurves.length === 0) {
    throw new Error(`Policy ${p.id} missing envoyCurves`);
  }
}

if (!Array.isArray(policies.osProfiles) || policies.osProfiles.length < 24) {
  throw new Error(`Expected >= 24 OS profiles, got ${policies.osProfiles?.length}`);
}
const seenOs = new Set();
for (const o of policies.osProfiles) {
  if (!o.id || seenOs.has(o.id)) throw new Error(`Invalid or duplicate OS profile: ${o.id}`);
  seenOs.add(o.id);
  if (!o.family || !o.wikiSlug || !slugs.has(o.wikiSlug)) {
    throw new Error(`OS profile ${o.id} has invalid/missing wikiSlug: ${o.wikiSlug}`);
  }
  if (!o.capabilities || !validCapStates.has(o.capabilities.openssl) || !validCapStates.has(o.capabilities.openssh) || !validCapStates.has(o.capabilities.postgresql)) {
    throw new Error(`OS profile ${o.id} missing valid per-service capabilities map`);
  }
  if (o.pqcNative !== (o.capabilities.openssl === 'supported')) {
    throw new Error(`OS profile ${o.id} pqcNative must equal (capabilities.openssl === 'supported')`);
  }
  for (const reqField of ['sshService', 'sshConfigPath', 'nginxConfigPath', 'apacheConfigPath', 'apacheBin', 'apacheService', 'pgConfigPath']) {
    if (!o[reqField]) throw new Error(`OS profile ${o.id} missing ${reqField}`);
  }
  if (o.evidenceUrl && !String(o.evidenceUrl).startsWith('https://')) {
    throw new Error(`OS profile ${o.id} evidenceUrl must use https:// (got ${o.evidenceUrl})`);
  }
}

// Validate data/recipe-templates.json contract & allowlisted placeholders
if (recipeTemplates.schema !== 'updatetls.recipe-templates.v1') {
  throw new Error(`Unexpected recipe-templates schema: ${recipeTemplates.schema}`);
}
if (!Array.isArray(recipeTemplates.services) || recipeTemplates.services.length < 10) {
  throw new Error(`Expected >= 10 declarative services, got ${recipeTemplates.services?.length}`);
}
const allowedPlaceholders = new Set([
  'os.id', 'os.label', 'os.openssl', 'os.sshService', 'os.sshConfigPath',
  'os.nginxConfigPath', 'os.apacheConfigPath', 'os.apacheBin', 'os.apacheService',
  'os.pgConfigPath', 'os.pgVersionNote',
  'policy.id', 'policy.badge', 'policy.nginxProtocols', 'policy.apacheProtocols',
  'policy.haproxyMinVer', 'policy.caddyProtocols', 'policy.olsSslProtocol',
  'policy.pgMinProtocol', 'policy.traefikMinVersion', 'policy.traefikCurvesFlow',
  'policy.envoyMinVersion', 'policy.envoyCurvesFlow', 'policy.openssl35Groups',
  'policy.openssl30Groups', 'policy.sshKexModern', 'policy.sshKexInterim', 'policy.sshKexClassical', 'policy.pg18Groups',
]);
function checkPlaceholders(str, ctxLabel) {
  if (typeof str !== 'string') return;
  for (const m of str.matchAll(/\{\{([^}]+)\}\}/g)) {
    if (!allowedPlaceholders.has(m[1])) {
      throw new Error(`Disallowed placeholder {{${m[1]}}} in ${ctxLabel}`);
    }
  }
}
const seenSvc = new Set();
for (const svc of recipeTemplates.services) {
  if (!svc.id || seenSvc.has(svc.id)) throw new Error(`Invalid or duplicate service: ${svc.id}`);
  seenSvc.add(svc.id);
  if (!svc.label?.en || !svc.label?.zh) throw new Error(`Service ${svc.id} missing bilingual label`);
  if (!slugs.has(svc.wikiSlug)) throw new Error(`Service ${svc.id} wikiSlug ${svc.wikiSlug} not in matrix`);
  const reqVariants = svc.capabilityKey === 'tongsuo-ntls'
    ? ['gm-tlcp', 'gm-rfc8998', 'gm-sm2-mlkem', 'international_tongsuo']
    : svc.capabilityKey === 'standalone'
      ? (svc.supportsStrictPqc ? ['standalone', 'gm_gateway_required'] : ['standalone', 'strict_unsupported', 'gm_gateway_required'])
      : svc.id === 'haproxy'
        ? ['native', 'non_native_strict_blocked', 'non_native_crash_guard', 'unknown_prereq_guard', 'gm_sni_passthrough']
        : ['native', 'non_native_strict_blocked', 'non_native_crash_guard', 'unknown_prereq_guard', 'gm_gateway_required'];
  for (const vk of reqVariants) {
    const v = svc.variants?.[vk];
    if (!v) throw new Error(`Service ${svc.id} missing required variant ${vk}`);
    if (v.actionable) {
      if (!v.artifact?.filename || !v.artifact?.placement || !v.artifact?.format || !v.artifact?.content) {
        throw new Error(`Actionable variant ${svc.id}.${vk} missing complete deployable artifact`);
      }
      checkPlaceholders(v.artifact.placement, `${svc.id}.${vk}.artifact.placement`);
      checkPlaceholders(v.artifact.content, `${svc.id}.${vk}.artifact.content`);
    } else if (v.artifact !== null) {
      throw new Error(`Blocked variant ${svc.id}.${vk} must have artifact: null`);
    }
    checkPlaceholders(v.verdictTitle?.en, `${svc.id}.${vk}.verdictTitle.en`);
    checkPlaceholders(v.verdictTitle?.zh, `${svc.id}.${vk}.verdictTitle.zh`);
    checkPlaceholders(v.verdictSummary?.en, `${svc.id}.${vk}.verdictSummary.en`);
    checkPlaceholders(v.verdictSummary?.zh, `${svc.id}.${vk}.verdictSummary.zh`);
    checkPlaceholders(v.crashWarning?.en, `${svc.id}.${vk}.crashWarning.en`);
    checkPlaceholders(v.crashWarning?.zh, `${svc.id}.${vk}.crashWarning.zh`);
    checkPlaceholders(v.configPath, `${svc.id}.${vk}.configPath`);
    checkPlaceholders(v.preflightCmd, `${svc.id}.${vk}.preflightCmd`);
    checkPlaceholders(v.verifyCmd, `${svc.id}.${vk}.verifyCmd`);
    checkPlaceholders(v.rollbackCmd, `${svc.id}.${vk}.rollbackCmd`);
    for (const dl of v.configDiff ?? []) checkPlaceholders(dl.text, `${svc.id}.${vk}.configDiff`);
  }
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
const seenVerifiedKeys = new Set();
for (const e of verified.entries) {
  if (seenVerifiedKeys.has(e.key)) throw new Error(`verified-recipes duplicate key: ${e.key}`);
  seenVerifiedKeys.add(e.key);
  if (!validOsIds.has(e.os)) throw new Error(`verified-recipes entry ${e.key} references unknown OS profile: ${e.os}`);
  if (!validServices.has(e.service)) throw new Error(`verified-recipes entry ${e.key} references unknown service: ${e.service}`);
  if (!validPolicyIds.has(e.policy)) throw new Error(`verified-recipes entry ${e.key} references unknown policy: ${e.policy}`);
  if (e.key !== `${e.os}|${e.service}|${e.policy}`) throw new Error(`verified-recipes key mismatch: ${e.key}`);
  if (e.artifactHash && !/^sha256:[0-9a-f]{64}$/.test(e.artifactHash)) {
    throw new Error(`verified-recipes entry ${e.key} has invalid artifactHash: ${e.artifactHash}`);
  }
  if (e.checkResults) {
    for (const [ck, cv] of Object.entries(e.checkResults)) {
      if (!validCheckStatuses.has(cv?.status)) {
        throw new Error(`verified-recipes entry ${e.key} has invalid checkResults.${ck}.status: ${cv?.status}`);
      }
    }
  }
}

// Validate snapshot datasets (time-series measurements, intentionally not embedded in Go catalog)
const benchmarks = JSON.parse(fs.readFileSync(path.join(root, 'data/benchmarks-latest.json'), 'utf8'));
if (
  benchmarks.schema !== 'updatetls.benchmarks.v1' ||
  !benchmarks.metadata ||
  !Array.isArray(benchmarks.results) ||
  benchmarks.results.length === 0
) {
  throw new Error('Invalid data/benchmarks-latest.json schema');
}
const vendorsDoc = JSON.parse(fs.readFileSync(path.join(root, 'data/vendors.json'), 'utf8'));
if (!Array.isArray(vendorsDoc.vendors) || vendorsDoc.vendors.length === 0) {
  throw new Error('Invalid data/vendors.json schema: missing vendors array');
}
const observatoryDoc = JSON.parse(fs.readFileSync(path.join(root, 'data/observatory-latest.json'), 'utf8'));
if (!observatoryDoc.metadata || !Array.isArray(observatoryDoc.samples) || observatoryDoc.samples.length === 0) {
  throw new Error('Invalid data/observatory-latest.json schema: missing metadata/samples');
}
const allowedBenchGroups = new Set(['X25519', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM1024_PURE']);
for (const r of benchmarks.results) {
  if (!allowedBenchGroups.has(r.groupName)) {
    throw new Error(`benchmarks-latest.json has non-canonical groupName: ${r.groupName}`);
  }
  if (!['ok', 'not_supported', 'error'].includes(r.status)) {
    throw new Error(`benchmarks-latest.json has invalid status: ${r.status}`);
  }
  if (r.status === 'ok' && (!(r.p50Ms > 0) || !(r.samples > 0))) {
    throw new Error(`benchmarks-latest.json ok row missing valid latency/samples: ${r.stack} ${r.groupName}`);
  }
}

// Enforce byte-identical parity between root data/*.json and shared Go catalog embedded copies
const CATALOG_PARITY_FILES = ['pqc-matrix.json', 'tls-policies.json', 'recipe-templates.json', 'standards.json', 'verified-recipes.json', 'vendors.json'];
const SNAPSHOT_FILES = new Set(['cqrp-cosigners.json', 'observatory-latest.json', 'observatory-cn-latest.json', 'benchmarks-latest.json']);
for (const file of CATALOG_PARITY_FILES) {
  const srcBytes = fs.readFileSync(path.join(root, 'data', file));
  const embBytes = fs.readFileSync(path.join(root, 'engine/pkg/catalog/data', file));
  if (!srcBytes.equals(embBytes)) {
    throw new Error(`Embedded Go catalog copy engine/pkg/catalog/data/${file} is out of sync with data/${file}!`);
  }
}
for (const fname of fs.readdirSync(path.join(root, 'data')).filter((f) => f.endsWith('.json'))) {
  if (!CATALOG_PARITY_FILES.includes(fname) && !SNAPSHOT_FILES.has(fname)) {
    throw new Error(`Unregistered data JSON file data/${fname} — register it in CATALOG_PARITY_FILES or SNAPSHOT_FILES in validate-data.mjs.`);
  }
}

console.log(
  `[OK] data/ validated: ${matrix.items.length} matrix entries (${matrix.items.filter((i) => i.verificationTier === 'live_tested_ovh_pve' || i.verificationTier === 'live_tested_ci').length} live-tested), ${policies.policies.length} TLS policies, ${policies.osProfiles.length} OS profiles, ${recipeTemplates.services.length} declarative services, ${standards.standards.length} standards, ${verified.entries.length} Lab-verified recipes, ${benchmarks.metadata.totalMeasuredCases} benchmark cases, CQRP v${cqrp.version} (${cqrp.operators.length} operators) — Go catalog embed parity verified.`
);
