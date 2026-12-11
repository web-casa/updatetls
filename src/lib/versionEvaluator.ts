// Isomorphic TypeScript version-range evaluator matching Go engine/pkg/catalog/version.go
// 1:1 on the shared cross-language fixture corpus (tests/fixtures/version-ranges/cases.json).
import matrixData from '../../data/pqc-matrix.json' with { type: 'json' };

export interface VersionRequirement {
  product: string;
  minVersion: string;
  note?: string;
}

export interface VersionRule {
  id: string;
  min?: string;
  maxExclusive?: string;
  distroMatch?: string[];
  packageMatch?: string[];
  state: 'default_enabled' | 'capable' | 'possible_backport' | 'interim' | 'conditional' | 'unsupported' | 'unknown';
  evidenceState: 'capable' | 'unknown' | 'classical_only';
  articleSlug?: string;
  algorithms?: string[];
  label: string;
  note?: string;
}

export interface VersionRangeSpec {
  productFamily: string;
  delegatesTo?: string;
  scheme?: 'semver' | 'openssl' | 'openssh' | 'go' | 'numeric';
  serviceManaged?: boolean;
  packages?: string[];
  aliases?: string[];
  legacyPackages?: string[];
  legacyLabel?: string;
  requires?: VersionRequirement[];
  rules?: VersionRule[];
}

export interface VersionEvalRequest {
  product: string;
  version: string;
  distro?: string;
  ecosystem?: string;
}

export interface VersionVerdict {
  schema: 'updatetls.version-verdict.v1';
  matched: boolean;
  productFamily?: string;
  matrixSlug?: string;
  docPath?: string;
  rawVersion: string;
  normalizedVersion?: string;
  parseConfidence: 'exact' | 'upstream_extracted' | 'unparseable';
  state: 'default_enabled' | 'capable' | 'possible_backport' | 'interim' | 'conditional' | 'unsupported' | 'unknown';
  evidenceState: 'capable' | 'unknown' | 'classical_only';
  capabilityStatus: 'inferred' | 'unknown';
  activationStatus: 'unknown';
  matchedRuleId?: string;
  algorithms: string[];
  requires?: VersionRequirement[];
  label: string;
  limitations: string;
  evidenceUrl?: string;
  lastReviewed?: string;
}

interface ParsedVersion {
  nums: [number, number, number, number];
  isPrerelease: boolean;
  upstreamExtracted: boolean;
  normalized: string;
  valid: boolean;
}

const RE_EPOCH = /^\d+:(.+)$/;
const RE_PRERELEASE_TAG = /^(?:alpha|beta|rc|dev|pre|snapshot)/i;
const RE_DISTRO_REV = /^(?:\d+(?:[a-zA-Z.+~][a-zA-Z0-9._~+-]*)?|r\d+)$/;
const RE_EXPLICIT_DISTRO_REV = /^(?:\d+[a-zA-Z.+~]*(?:deb|ubuntu|el\d|fc\d|alpine|suse|oe\d|amzn|rhel|rocky|alma)[a-zA-Z0-9._~+-]*|r\d+)$/i;
const MAX_VERSION_COMPONENT = 999_999_999;

function parseBoundedUint(s?: string): number | null {
  if (!s) return 0;
  if (s.length > 9 || !/^\d+$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < 0 || n > MAX_VERSION_COMPONENT) return null;
  return n;
}
const RE_OPENSSH = /^(\d+)\.(\d+)(?:p(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?$/;
const RE_OPENSSL = /^(\d+)\.(\d+)(?:\.(\d+))?([a-z])?(?:[-~]([a-zA-Z0-9._-]+))?$/;
const RE_GO = /^(\d+)\.(\d+)(?:\.(\d+))?(?:(rc|beta|alpha)(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?$/;
const RE_SEMVER = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-~]([a-zA-Z0-9._-]+))?(?:\+([a-zA-Z0-9._-]+))?$/;

const INVALID_PARSED: ParsedVersion = {
  nums: [0, 0, 0, 0],
  isPrerelease: false,
  upstreamExtracted: false,
  normalized: '',
  valid: false,
};

function isPkgEcosystem(eco?: string): boolean {
  const low = (eco ?? '').trim().toLowerCase();
  return low === 'dpkg' || low === 'rpm' || low === 'apk';
}

function parseTypedVersion(raw: string, scheme: string, ecosystem?: string): ParsedVersion {
  let s = (raw ?? '').trim();
  if (!s || s.length > 128) return INVALID_PARSED;

  if (scheme === 'go' && /^go\d/i.test(s)) {
    s = s.slice(2);
  } else if (scheme === 'openssh') {
    const low = s.toLowerCase();
    if (low.startsWith('openssh_') || low.startsWith('openssh-')) {
      s = s.slice(8);
    }
  } else if (scheme === 'openssl' && s.toLowerCase().startsWith('openssl ')) {
    s = s.slice(8).trim();
  }
  if (/^[vV]\d/.test(s)) {
    s = s.slice(1);
  }

  const wsIdx = s.search(/[ \t]/);
  if (wsIdx > 0) s = s.slice(0, wsIdx);

  const explicitPkgEco = isPkgEcosystem(ecosystem);
  const omittedEco = !(ecosystem ?? '').trim();
  let extracted = false;
  if (explicitPkgEco || omittedEco) {
    const em = s.match(RE_EPOCH);
    if (em) {
      s = em[1];
      extracted = true;
    }
    const dash = s.indexOf('-');
    if (dash > 0) {
      const tail = s.slice(dash + 1);
      const revMatch = (explicitPkgEco && RE_DISTRO_REV.test(tail)) || (omittedEco && RE_EXPLICIT_DISTRO_REV.test(tail));
      if (!RE_PRERELEASE_TAG.test(tail) && revMatch) {
        s = s.slice(0, dash);
        extracted = true;
      }
    }
    if (explicitPkgEco) {
      const plus = s.indexOf('+');
      if (plus > 0) {
        s = s.slice(0, plus);
        extracted = true;
      }
    }
  }

  if (scheme === 'openssh') {
    const m = s.match(RE_OPENSSH);
    if (!m) return INVALID_PARSED;
    const maj = parseBoundedUint(m[1]);
    const min = parseBoundedUint(m[2]);
    const pat = parseBoundedUint(m[3]);
    if (maj === null || min === null || pat === null) return INVALID_PARSED;
    const isPre = Boolean(m[4]);
    const norm = `${maj}.${min}p${pat}${isPre ? '-' + m[4] : ''}`;
    return { nums: [maj, min, pat, 0], isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true };
  }

  if (scheme === 'openssl') {
    const m = s.match(RE_OPENSSL);
    if (!m) return INVALID_PARSED;
    const maj = parseBoundedUint(m[1]);
    const min = parseBoundedUint(m[2]);
    const pat = parseBoundedUint(m[3]);
    if (maj === null || min === null || pat === null) return INVALID_PARSED;
    const letter = m[4] ? m[4].charCodeAt(0) - 96 : 0;
    const isPre = Boolean(m[5]);
    const norm = `${maj}.${min}.${pat}${m[4] || ''}${isPre ? '-' + m[5] : ''}`;
    return { nums: [maj, min, pat, letter], isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true };
  }

  if (scheme === 'go') {
    const m = s.match(RE_GO);
    if (!m) return INVALID_PARSED;
    const maj = parseBoundedUint(m[1]);
    const min = parseBoundedUint(m[2]);
    const pat = parseBoundedUint(m[3]);
    if (maj === null || min === null || pat === null) return INVALID_PARSED;
    const isPre = Boolean(m[4] || m[6]);
    const suffix = m[4] ? `${m[4]}${m[5]}` : m[6] ? `-${m[6]}` : '';
    const norm = `${maj}.${min}.${pat}${suffix}`;
    return { nums: [maj, min, pat, 0], isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true };
  }

  const m = s.match(RE_SEMVER);
  if (!m) return INVALID_PARSED;
  const p0 = parseBoundedUint(m[1]);
  const p1 = parseBoundedUint(m[2]);
  const p2 = parseBoundedUint(m[3]);
  const p3 = parseBoundedUint(m[4]);
  if (p0 === null || p1 === null || p2 === null || p3 === null) return INVALID_PARSED;
  const isPre = Boolean(m[5]);
  const base = m[4] !== undefined ? `${p0}.${p1}.${p2}.${p3}` : `${p0}.${p1}.${p2}`;
  const norm = `${base}${isPre ? '-' + m[5] : ''}`;
  return { nums: [p0, p1, p2, p3], isPrerelease: isPre, upstreamExtracted: extracted, normalized: norm, valid: true };
}

function compareParsed(a: ParsedVersion, b: ParsedVersion): number {
  for (let i = 0; i < 4; i++) {
    if (a.nums[i] !== b.nums[i]) return a.nums[i] < b.nums[i] ? -1 : 1;
  }
  if (a.isPrerelease !== b.isPrerelease) return a.isPrerelease ? -1 : 1;
  return 0;
}

type RawEntry = (typeof matrixData.items)[number] & {
  docPath?: string;
  versionRanges?: VersionRangeSpec;
};

const bySlug = new Map<string, RawEntry>();
const ownerByKey = new Map<string, RawEntry>();
const legacyOwnerByPkg = new Map<string, RawEntry>();

for (const item of matrixData.items as RawEntry[]) {
  bySlug.set(item.slug.toLowerCase(), item);
}
for (const item of matrixData.items as RawEntry[]) {
  const vr = item.versionRanges;
  if (!vr || vr.delegatesTo) continue;
  const reg = (k?: string) => {
    const low = (k ?? '').trim().toLowerCase();
    if (low) ownerByKey.set(low, item);
  };
  reg(item.slug);
  reg(vr.productFamily);
  for (const a of vr.aliases ?? []) reg(a);
  for (const p of vr.packages ?? []) reg(p);
  for (const lp of vr.legacyPackages ?? []) {
    const low = lp.trim().toLowerCase();
    if (low) legacyOwnerByPkg.set(low, item);
  }
}

const RE_CODEIT_LIBSSL_QUIC = /^libssl-quic\d+(?:\.\d+)*$/;
const RE_POSTGRES_MAJOR_PKG = /^postgresql-\d+$/;

function normalizeDynamicPkgKey(low: string): string {
  if (RE_CODEIT_LIBSSL_QUIC.test(low)) return 'libssl-quic';
  if (RE_POSTGRES_MAJOR_PKG.test(low)) return 'postgresql';
  return low;
}

export function evaluateVersion(req: VersionEvalRequest): VersionVerdict {
  const rawProdKey = (req.product ?? '').trim().toLowerCase();
  const normProdKey = normalizeDynamicPkgKey(rawProdKey);
  const rawVer = (req.version ?? '').trim();
  const distroKey = (req.distro ?? '').trim().toLowerCase();

  const verdict: VersionVerdict = {
    schema: 'updatetls.version-verdict.v1',
    matched: false,
    rawVersion: rawVer,
    parseConfidence: 'unparseable',
    state: 'unknown',
    evidenceState: 'unknown',
    capabilityStatus: 'unknown',
    activationStatus: 'unknown',
    algorithms: [],
    label: 'Unmatched Product',
    limitations: 'Version-based inference reflects upstream/packaged capability only and cannot prove runtime activation or live TLS negotiation.',
  };
  if (!rawProdKey) return verdict;

  const legacyOwner =
    legacyOwnerByPkg.get(rawProdKey) ?? (normProdKey !== rawProdKey ? legacyOwnerByPkg.get(normProdKey) : undefined);
  if (legacyOwner?.versionRanges) {
    const vr = legacyOwner.versionRanges;
    verdict.matched = true;
    verdict.productFamily = vr.productFamily;
    verdict.matrixSlug = legacyOwner.slug;
    verdict.docPath = legacyOwner.docPath;
    verdict.state = 'unsupported';
    verdict.evidenceState = 'unknown';
    verdict.capabilityStatus = 'inferred';
    verdict.matchedRuleId = `${vr.productFamily}-legacy-package`;
    verdict.label = vr.legacyLabel || 'Legacy Package (Unsupported)';
    verdict.evidenceUrl = legacyOwner.evidence?.url;
    verdict.lastReviewed = legacyOwner.evidence?.humanVerifiedAt;
    const parsed = parseTypedVersion(rawVer, vr.scheme || 'semver', req.ecosystem);
    if (parsed.valid) {
      verdict.normalizedVersion = parsed.normalized;
      verdict.parseConfidence = parsed.upstreamExtracted ? 'upstream_extracted' : 'exact';
    }
    return verdict;
  }

  let owner = ownerByKey.get(rawProdKey) ?? (normProdKey !== rawProdKey ? ownerByKey.get(normProdKey) : undefined);
  if (!owner) {
    const direct = bySlug.get(rawProdKey) ?? (normProdKey !== rawProdKey ? bySlug.get(normProdKey) : undefined);
    if (direct?.versionRanges?.delegatesTo) {
      owner = bySlug.get(direct.versionRanges.delegatesTo.toLowerCase());
    }
  }
  if (!owner?.versionRanges) return verdict;

  const vr = owner.versionRanges;
  verdict.matched = true;
  verdict.productFamily = vr.productFamily;
  verdict.matrixSlug = owner.slug;
  verdict.docPath = owner.docPath;
  verdict.evidenceUrl = owner.evidence?.url;
  verdict.lastReviewed = owner.evidence?.humanVerifiedAt;
  if (vr.requires?.length) {
    verdict.requires = vr.requires.map((r) => ({ ...r }));
  }

  const scheme = vr.scheme || 'semver';
  const parsed = parseTypedVersion(rawVer, scheme, req.ecosystem);
  if (!parsed.valid) {
    verdict.parseConfidence = 'unparseable';
    verdict.state = 'unknown';
    verdict.evidenceState = 'unknown';
    verdict.capabilityStatus = 'unknown';
    verdict.label = 'Version Unparseable (Cannot Evaluate)';
    return verdict;
  }

  verdict.normalizedVersion = parsed.normalized;
  verdict.parseConfidence = parsed.upstreamExtracted ? 'upstream_extracted' : 'exact';

  for (const rule of vr.rules ?? []) {
    if (rule.packageMatch?.length) {
      if (!rule.packageMatch.some((p) => {
        const low = p.toLowerCase();
        return low === rawProdKey || low === normProdKey;
      })) {
        continue;
      }
    }
    if (rule.distroMatch?.length) {
      if (!distroKey || !rule.distroMatch.some((d) => d.toLowerCase() === distroKey)) {
        continue;
      }
    }
    if (rule.min) {
      const minP = parseTypedVersion(rule.min, scheme);
      if (!minP.valid || compareParsed(parsed, minP) < 0) continue;
    }
    if (rule.maxExclusive) {
      const maxP = parseTypedVersion(rule.maxExclusive, scheme);
      if (!maxP.valid || compareParsed(parsed, maxP) >= 0) continue;
    }

    verdict.state = rule.state;
    verdict.evidenceState = rule.evidenceState;
    verdict.matchedRuleId = rule.id;
    verdict.label = rule.label;
    verdict.algorithms = [...(rule.algorithms ?? [])];
    verdict.capabilityStatus = rule.state === 'possible_backport' || rule.state === 'unknown' ? 'unknown' : 'inferred';
    if (rule.note) verdict.limitations = rule.note;
    if (rule.articleSlug) {
      const art = bySlug.get(rule.articleSlug.toLowerCase());
      if (art) {
        verdict.matrixSlug = art.slug;
        verdict.docPath = art.docPath;
        verdict.evidenceUrl = art.evidence?.url;
        verdict.lastReviewed = art.evidence?.humanVerifiedAt;
      }
    }
    return verdict;
  }

  verdict.state = 'unknown';
  verdict.evidenceState = 'unknown';
  verdict.capabilityStatus = 'unknown';
  verdict.label = 'No Matching Version Rule';
  return verdict;
}

export function listTrackedProductFamilies(): Array<{ family: string; slug: string; name: string; aliases: string[] }> {
  const out: Array<{ family: string; slug: string; name: string; aliases: string[] }> = [];
  for (const item of matrixData.items as RawEntry[]) {
    if (!item.versionRanges || item.versionRanges.delegatesTo) continue;
    out.push({
      family: item.versionRanges.productFamily,
      slug: item.slug,
      name: item.name,
      aliases: item.versionRanges.aliases ?? [],
    });
  }
  return out;
}
