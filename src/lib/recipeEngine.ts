import rawPolicies from '../../data/tls-policies.json' with { type: 'json' };
import rawTemplates from '../../data/recipe-templates.json' with { type: 'json' };
import rawVerifiedRecipes from '../../data/verified-recipes.json' with { type: 'json' };

export type PolicyId =
  | 'pqc-preferred'
  | 'pqc-required'
  | 'modern'
  | 'compatible'
  | 'gm-tlcp'
  | 'gm-rfc8998'
  | 'gm-sm2-mlkem';
export type PolicyTrack = 'international' | 'gm';
export type CapabilityState = 'supported' | 'interim' | 'unsupported' | 'unknown';
export type CheckStatus = 'pass' | 'fail' | 'not_run' | 'not_applicable';

export interface BilingualText {
  en: string;
  zh: string;
}

export interface LabCheckResult {
  status: CheckStatus;
  observed?: string;
  method?: string;
}

export interface ControlCheck {
  controlPassed: boolean;
  expectedDiagnostic: string;
  observedDiagnostic: string;
}

export interface VerifiedLabEntry {
  key: string;
  os: string;
  service: string;
  policy: string;
  outcome: 'verified_pass' | 'verified_crash_guard';
  scope?: 'container_image' | 'distro_systemd';
  runner: 'testcontainers-go' | 'ovh-pve-systemd';
  artifactHash?: string;
  rulesVersion?: string;
  imageRef?: string;
  imageId?: string;
  imageDigest?: string;
  repoDigest?: string;
  testedPlatform?: string;
  softwareVersion: string;
  opensslVersion?: string;
  negotiatedGroup?: string;
  checks: {
    syntaxCheck: boolean;
    serviceStart: boolean;
    pqcHandshake: boolean;
    classicalFallback: boolean;
    classicalRejected?: boolean;
    tls12Accepted?: boolean;
    tls12Rejected?: boolean;
    sshKexNegotiated?: boolean;
    rollbackVerified: boolean;
  };
  checkResults?: Record<string, LabCheckResult>;
  controlCheck?: ControlCheck;
  notes: string;
  testedAt: string;
  gitCommit: string;
  artifactMatches?: boolean;
}

export interface PolicyProfile {
  id: PolicyId;
  track: PolicyTrack;
  label: BilingualText;
  badge: string;
  tlsVersions: string[];
  nginxProtocols: string;
  apacheProtocols: string;
  haproxyMinVer: string;
  caddyProtocols: string;
  olsSslProtocol: string;
  pgMinProtocol: string;
  traefikMinVersion: string;
  traefikCurves: string[];
  envoyMinVersion: string;
  envoyCurves: string[];
  openssl35Groups: string;
  openssl30Groups: string;
  sshKexModern: string;
  sshKexInterim: string;
  sshKexClassical: string;
  pg18Groups: string;
  summary: BilingualText;
}

export interface OSCapabilities {
  openssl: CapabilityState;
  openssh: CapabilityState;
  postgresql: CapabilityState;
}

export interface OSProfile {
  id: string;
  label: string;
  family: string;
  wikiSlug: string;
  openssl: string;
  pqcNative: boolean;
  capabilities: OSCapabilities;
  sshService: string;
  sshConfigPath: string;
  nginxConfigPath: string;
  apacheConfigPath: string;
  apacheBin: string;
  apacheService: string;
  pgConfigPath: string;
  pgVersionNote: string;
  evidenceBadge: string;
  evidenceUrl: string;
}

export interface TopologyDef {
  id: string;
  label: BilingualText;
  note: BilingualText;
}

export interface DiffLine {
  type: 'ctx' | 'del' | 'add';
  text: string;
}

export interface RecipeArtifact {
  filename: string;
  placement: string;
  format: string;
  content: string;
}

interface VariantTemplate {
  actionable: boolean;
  verdict: 'safe-config-only' | 'crash-risk-upgrade-needed' | 'workaround-available';
  verdictTitle: BilingualText;
  verdictSummary: BilingualText;
  crashWarning?: BilingualText;
  configPath: string;
  artifact: RecipeArtifact | null;
  configDiff: DiffLine[];
  strictCdnNoteOverride?: BilingualText;
  preflightCmd: string;
  verifyCmd: string;
  rollbackCmd: string;
}

export interface ServiceTemplate {
  id: string;
  label: BilingualText;
  wikiSlug: string;
  tlsStack: 'system-openssl' | 'go-stdlib' | 'bundled-boringssl' | 'tongsuo-8.5';
  capabilityKey: 'openssl' | 'openssh' | 'postgresql' | 'standalone' | 'tongsuo-ntls';
  supportsStrictPqc: boolean;
  topologyMode: 'http' | 'ssh' | 'database';
  variants: Record<string, VariantTemplate>;
}

export interface RecipeRequest {
  os: string;
  service: string;
  policy?: string;
  topology?: string;
  lang?: string;
}

export interface ConfigRecipeResult {
  os: string;
  service: string;
  policy: string;
  policyTrack: PolicyTrack;
  topology: string;
  lang: 'en' | 'zh';
  rulesVersion: string;
  templateVersion: string;
  variant: string;
  serviceCapability: CapabilityState;
  tlsStack: string;
  wikiSlug: string;
  osWikiSlug: string;
  actionable: boolean;
  verdict: 'safe-config-only' | 'crash-risk-upgrade-needed' | 'workaround-available';
  verdictTitle: string;
  verdictSummary: string;
  crashWarning?: string;
  policyBadge: string;
  policySummaryEn: string;
  policySummaryZh: string;
  evidenceBadge: string;
  evidenceUrl: string;
  osNote: string;
  preflightCmd: string;
  configPath: string;
  artifact: RecipeArtifact | null;
  artifactHash: string;
  configDiff: DiffLine[];
  cdnNote: string;
  verifyCmd: string;
  rollbackCmd: string;
  labVerified: VerifiedLabEntry[];
}

export class RecipeValidationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = 'RecipeValidationError';
    this.code = code;
  }
}

export const TLS_RULES_VERSION: string = rawPolicies.rulesVersion;
export const RECIPE_TEMPLATE_VERSION: string = rawTemplates.version;
export const POLICY_PROFILES: PolicyProfile[] = rawPolicies.policies as PolicyProfile[];
export const OS_PROFILES: OSProfile[] = rawPolicies.osProfiles as OSProfile[];
export const SERVICE_TEMPLATES: ServiceTemplate[] = rawTemplates.services as unknown as ServiceTemplate[];
export const TOPOLOGY_DEFS: TopologyDef[] = rawTemplates.topologies as TopologyDef[];
export const LAB_VERIFIED_ENTRIES: VerifiedLabEntry[] = (rawVerifiedRecipes.entries ?? []) as VerifiedLabEntry[];

// Pure synchronous RFC 6234 SHA-256 (zero Node-only imports so SSR, CLI tests, and browser bundles stay identical).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256HexUtf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, '0')).join('');
}

function yamlFlowArray(items: string[]): string {
  if (!items || items.length === 0) return '[]';
  return '[' + items.map((s) => `"${s}"`).join(', ') + ']';
}

function computeArtifactHash(rulesVersion: string, serviceId: string, art: RecipeArtifact | null): string {
  if (!art) return '';
  const payload = `${rulesVersion}\n${serviceId}\n${art.format}\n${art.content}`;
  return `sha256:${sha256HexUtf8(payload)}`;
}

function pickLang(text: BilingualText, lang: 'en' | 'zh'): string {
  return lang === 'zh' && text.zh ? text.zh : text.en;
}

function interpolate(tmpl: string, vars: Record<string, string>): string {
  let out = tmpl;
  for (const [k, v] of Object.entries(vars)) {
    out = out.split(`{{${k}}}`).join(v);
  }
  if (out.includes('{{') || out.includes('}}')) {
    throw new Error(`unresolved placeholder in ${JSON.stringify(out)}`);
  }
  return out;
}

function capabilityForKey(os: OSProfile, key: ServiceTemplate['capabilityKey']): CapabilityState {
  if (key === 'standalone') return 'supported';
  if (key === 'tongsuo-ntls') return 'unknown';
  return os.capabilities[key] ?? 'unknown';
}

function selectVariant(svc: ServiceTemplate, pol: PolicyProfile, capState: CapabilityState): string {
  if (pol.track === 'gm') {
    if (svc.variants[pol.id]) return pol.id;
    if (svc.variants.gm_sni_passthrough) return 'gm_sni_passthrough';
    return 'gm_gateway_required';
  }
  if (svc.capabilityKey === 'tongsuo-ntls') {
    return 'international_tongsuo';
  }
  if (!svc.supportsStrictPqc && pol.id === 'pqc-required') {
    return 'strict_unsupported';
  }
  if (svc.capabilityKey === 'standalone') {
    return 'standalone';
  }
  if (capState === 'supported') {
    return 'native';
  }
  if (pol.id === 'pqc-required') {
    return 'non_native_strict_blocked';
  }
  if (capState === 'interim' && svc.variants['interim_sntrup']) {
    return 'interim_sntrup';
  }
  if (capState === 'unknown') {
    return 'unknown_prereq_guard';
  }
  return 'non_native_crash_guard';
}

export function findVerifiedLabEntries(osId: string, serviceId: string, policyId: string): VerifiedLabEntry[] {
  const key = `${osId}|${serviceId}|${policyId}`;
  return LAB_VERIFIED_ENTRIES.filter((e) => e.key === key);
}

export function renderRecipeStrict(req: RecipeRequest): ConfigRecipeResult {
  const osId = (req.os ?? '').trim();
  const svcId = (req.service ?? '').trim();
  const polId = (req.policy ?? '').trim() || 'pqc-preferred';
  const topoId = (req.topology ?? '').trim() || 'direct';
  const langRaw = (req.lang ?? '').trim() || 'en';

  if (!osId) throw new RecipeValidationError('missing_os', "parameter 'os' is required");
  if (!svcId) throw new RecipeValidationError('missing_service', "parameter 'service' is required");
  if (langRaw !== 'en' && langRaw !== 'zh') {
    throw new RecipeValidationError('unknown_lang', `unsupported lang "${langRaw}" (must be 'en' or 'zh')`);
  }
  const lang: 'en' | 'zh' = langRaw;

  const osProf = OS_PROFILES.find((o) => o.id === osId);
  if (!osProf) throw new RecipeValidationError('unknown_os', `unknown os profile "${osId}"`);

  const svcTmpl = SERVICE_TEMPLATES.find((s) => s.id === svcId);
  if (!svcTmpl) throw new RecipeValidationError('unknown_service', `unknown service "${svcId}"`);

  const pol = POLICY_PROFILES.find((p) => p.id === polId);
  if (!pol) throw new RecipeValidationError('unknown_policy', `unknown policy "${polId}"`);

  const topo = TOPOLOGY_DEFS.find((t) => t.id === topoId);
  if (!topo) throw new RecipeValidationError('unknown_topology', `unknown topology "${topoId}"`);

  const capState = capabilityForKey(osProf, svcTmpl.capabilityKey);
  const variantKey = selectVariant(svcTmpl, pol, capState);
  const vTmpl = svcTmpl.variants[variantKey];
  if (!vTmpl) {
    throw new Error(`template "${svcTmpl.id}" missing variant "${variantKey}"`);
  }

  const vars: Record<string, string> = {
    'os.id': osProf.id,
    'os.label': osProf.label,
    'os.openssl': osProf.openssl,
    'os.sshService': osProf.sshService,
    'os.sshConfigPath': osProf.sshConfigPath,
    'os.nginxConfigPath': osProf.nginxConfigPath,
    'os.apacheConfigPath': osProf.apacheConfigPath,
    'os.apacheBin': osProf.apacheBin,
    'os.apacheService': osProf.apacheService,
    'os.pgConfigPath': osProf.pgConfigPath,
    'os.pgVersionNote': osProf.pgVersionNote,
    'policy.id': pol.id,
    'policy.badge': pol.badge,
    'policy.nginxProtocols': pol.nginxProtocols,
    'policy.apacheProtocols': pol.apacheProtocols,
    'policy.haproxyMinVer': pol.haproxyMinVer,
    'policy.caddyProtocols': pol.caddyProtocols,
    'policy.olsSslProtocol': pol.olsSslProtocol,
    'policy.pgMinProtocol': pol.pgMinProtocol,
    'policy.traefikMinVersion': pol.traefikMinVersion,
    'policy.traefikCurvesFlow': yamlFlowArray(pol.traefikCurves),
    'policy.envoyMinVersion': pol.envoyMinVersion,
    'policy.envoyCurvesFlow': yamlFlowArray(pol.envoyCurves),
    'policy.openssl35Groups': pol.openssl35Groups,
    'policy.openssl30Groups': pol.openssl30Groups,
    'policy.sshKexModern': pol.sshKexModern,
    'policy.sshKexInterim': pol.sshKexInterim,
    'policy.sshKexClassical': pol.sshKexClassical,
    'policy.pg18Groups': pol.pg18Groups,
  };

  const verdictTitle = interpolate(pickLang(vTmpl.verdictTitle, lang), vars);
  const verdictSummary = interpolate(pickLang(vTmpl.verdictSummary, lang), vars);
  const crashWarning = vTmpl.crashWarning ? interpolate(pickLang(vTmpl.crashWarning, lang), vars) : '';
  const configPath = interpolate(vTmpl.configPath, vars);
  const preflightCmd = interpolate(vTmpl.preflightCmd, vars);
  const verifyCmd = interpolate(vTmpl.verifyCmd, vars);
  const rollbackCmd = interpolate(vTmpl.rollbackCmd, vars);

  let renderedArt: RecipeArtifact | null = null;
  if (vTmpl.artifact) {
    renderedArt = {
      filename: vTmpl.artifact.filename,
      placement: interpolate(vTmpl.artifact.placement, vars),
      format: vTmpl.artifact.format,
      content: interpolate(vTmpl.artifact.content, vars),
    };
  }
  const artifactHash = computeArtifactHash(TLS_RULES_VERSION, svcTmpl.id, renderedArt);

  const configDiff: DiffLine[] = vTmpl.configDiff.map((d) => ({
    type: d.type,
    text: interpolate(d.text, vars),
  }));

  const svcTopoNotes = rawTemplates.serviceTopologyNotes as Record<string, BilingualText>;
  let cdnNoteRaw = pickLang(topo.note, lang);
  if (svcTmpl.topologyMode === 'ssh' && svcTopoNotes.ssh) {
    cdnNoteRaw = pickLang(svcTopoNotes.ssh, lang);
  } else if (svcTmpl.topologyMode === 'database' && svcTopoNotes.database) {
    cdnNoteRaw = pickLang(svcTopoNotes.database, lang);
  }
  if (pol.id === 'pqc-required' && vTmpl.strictCdnNoteOverride) {
    cdnNoteRaw = pickLang(vTmpl.strictCdnNoteOverride, lang);
  }
  const cdnNote = interpolate(cdnNoteRaw, vars);

  const labVerified: VerifiedLabEntry[] = findVerifiedLabEntries(osProf.id, svcTmpl.id, pol.id).map((e) => ({
    ...e,
    artifactMatches: Boolean(e.artifactHash && artifactHash && e.artifactHash === artifactHash),
  }));

  const out: ConfigRecipeResult = {
    os: osProf.id,
    service: svcTmpl.id,
    policy: pol.id,
    policyTrack: pol.track,
    topology: topo.id,
    lang,
    rulesVersion: TLS_RULES_VERSION,
    templateVersion: RECIPE_TEMPLATE_VERSION,
    variant: variantKey,
    serviceCapability: capState,
    tlsStack: svcTmpl.tlsStack,
    wikiSlug: svcTmpl.wikiSlug,
    osWikiSlug: osProf.wikiSlug,
    actionable: vTmpl.actionable,
    verdict: vTmpl.verdict,
    verdictTitle,
    verdictSummary,
    ...(crashWarning ? { crashWarning } : {}),
    policyBadge: pol.badge,
    policySummaryEn: pol.summary.en,
    policySummaryZh: pol.summary.zh,
    evidenceBadge: osProf.evidenceBadge,
    evidenceUrl: osProf.evidenceUrl,
    osNote: osProf.pgVersionNote,
    preflightCmd,
    configPath,
    artifact: renderedArt,
    artifactHash,
    configDiff,
    cdnNote,
    verifyCmd,
    rollbackCmd,
    labVerified,
  };
  return out;
}
