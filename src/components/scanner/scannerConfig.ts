import type { Lang } from '../../i18n/config';

export type ScanTone = 'safe' | 'warn' | 'danger';

export interface QuickExampleSite {
  host: string;
  tone: ScanTone;
  badgeZh: string;
  badgeEn: string;
  hintZh: string;
  hintEn: string;
}

export interface ScanProtocolDef {
  id: string;
  label: string;
  shortLabel: string;
  port: string;
  prefix: string;
  placeholder: string;
  examples: string[];
}

export const DEFAULT_SCAN_HOST = 'cloudflare.com';

export const QUICK_EXAMPLE_SITES: readonly QuickExampleSite[] = [
  {
    host: 'google.com',
    tone: 'safe',
    badgeZh: '双安全',
    badgeEn: 'PQC + 2027 OK',
    hintZh: 'PQC 已启用（X25519MLKEM768）· Chrome 2027 信任链正常',
    hintEn: 'PQC active (X25519MLKEM768) · Chrome 2027 trust chain OK',
  },
  {
    host: 'microsoft.com',
    tone: 'safe',
    badgeZh: '双安全',
    badgeEn: 'PQC + 2027 OK',
    hintZh: 'PQC 已启用（X25519MLKEM768）· Chrome 2027 信任链正常',
    hintEn: 'PQC active (X25519MLKEM768) · Chrome 2027 trust chain OK',
  },
  {
    host: 'youtube.com',
    tone: 'safe',
    badgeZh: '双安全',
    badgeEn: 'PQC + 2027 OK',
    hintZh: 'PQC 已启用（X25519MLKEM768）· Chrome 2027 信任链正常',
    hintEn: 'PQC active (X25519MLKEM768) · Chrome 2027 trust chain OK',
  },
  {
    host: 'cloudflare.com',
    tone: 'warn',
    badgeZh: '2027 风险',
    badgeEn: '2027 CA Risk',
    hintZh: 'PQC 已启用（X25519MLKEM768）· 但 Chrome 2027 证书链含 P-256 中间 CA',
    hintEn: 'PQC active (X25519MLKEM768) · Chrome 2027 P-256 intermediate CA at risk',
  },
  {
    host: 'amazon.com',
    tone: 'warn',
    badgeZh: '缺 PQC',
    badgeEn: 'No PQC',
    hintZh: 'Chrome 2027 正常 · 未启用后量子加密（传统 X25519）',
    hintEn: 'Chrome 2027 OK · No post-quantum encryption (classical X25519)',
  },
  {
    host: 'netflix.com',
    tone: 'warn',
    badgeZh: '缺 PQC',
    badgeEn: 'No PQC',
    hintZh: 'Chrome 2027 正常 · 未启用后量子加密（传统 X25519）',
    hintEn: 'Chrome 2027 OK · No post-quantum encryption (classical X25519)',
  },
  {
    host: 'github.com',
    tone: 'danger',
    badgeZh: '双重风险',
    badgeEn: 'High Risk',
    hintZh: '未启用后量子加密（X25519）· 且 Chrome 2027 证书链受影响',
    hintEn: 'No PQC encryption (X25519) · Chrome 2027 P-256 CA chain at risk',
  },
  {
    host: 'cambridge.org',
    tone: 'danger',
    badgeZh: '双重风险',
    badgeEn: 'High Risk',
    hintZh: '未启用后量子加密（X25519）· 且 Chrome 2027 证书链受影响',
    hintEn: 'No PQC encryption (X25519) · Chrome 2027 P-256 CA chain at risk',
  },
] as const;

export const PROTOCOL_EXAMPLE_SITES: Record<string, readonly QuickExampleSite[]> = {
  https: QUICK_EXAMPLE_SITES,
  dot: [
    { host: 'dns.google', tone: 'safe', badgeZh: 'DoT 853', badgeEn: 'DoT 853', hintZh: 'Google Public DNS over TLS (853)', hintEn: 'Google Public DNS over TLS (853)' },
    { host: 'one.one.one.one', tone: 'safe', badgeZh: 'DoT 853', badgeEn: 'DoT 853', hintZh: 'Cloudflare DNS over TLS (853)', hintEn: 'Cloudflare DNS over TLS (853)' },
    { host: 'dns.quad9.net', tone: 'warn', badgeZh: 'DoT 853', badgeEn: 'DoT 853', hintZh: 'Quad9 DNS over TLS (853)', hintEn: 'Quad9 DNS over TLS (853)' },
  ],
  doq: [
    { host: 'dns.adguard-dns.com', tone: 'warn', badgeZh: 'DoQ 853', badgeEn: 'DoQ 853', hintZh: 'AdGuard DNS over QUIC (853)', hintEn: 'AdGuard DNS over QUIC (853)' },
    { host: 'dns.nextdns.io', tone: 'warn', badgeZh: 'DoQ 853', badgeEn: 'DoQ 853', hintZh: 'NextDNS over QUIC (853)', hintEn: 'NextDNS over QUIC (853)' },
  ],
  'smtp-starttls': [
    { host: 'smtp.gmail.com', tone: 'safe', badgeZh: 'STARTTLS 587', badgeEn: 'STARTTLS 587', hintZh: 'Gmail SMTP STARTTLS (587)', hintEn: 'Gmail SMTP STARTTLS (587)' },
    { host: 'smtp.qq.com', tone: 'warn', badgeZh: 'STARTTLS 587', badgeEn: 'STARTTLS 587', hintZh: 'QQ Mail SMTP STARTTLS (587)', hintEn: 'QQ Mail SMTP STARTTLS (587)' },
    { host: 'smtp.mail.me.com', tone: 'warn', badgeZh: 'STARTTLS 587', badgeEn: 'STARTTLS 587', hintZh: 'iCloud SMTP STARTTLS (587)', hintEn: 'iCloud SMTP STARTTLS (587)' },
    { host: 'smtp.office365.com', tone: 'warn', badgeZh: 'STARTTLS 587', badgeEn: 'STARTTLS 587', hintZh: 'Microsoft 365 SMTP STARTTLS (587)', hintEn: 'Microsoft 365 SMTP STARTTLS (587)' },
  ],
  smtps: [
    { host: 'smtp.gmail.com', tone: 'safe', badgeZh: 'SMTPS 465', badgeEn: 'SMTPS 465', hintZh: 'Gmail SMTPS Implicit TLS (465)', hintEn: 'Gmail SMTPS Implicit TLS (465)' },
    { host: 'smtp.qq.com', tone: 'warn', badgeZh: 'SMTPS 465', badgeEn: 'SMTPS 465', hintZh: 'QQ Mail SMTPS (465)', hintEn: 'QQ Mail SMTPS (465)' },
    { host: 'smtp.163.com', tone: 'warn', badgeZh: 'SMTPS 465', badgeEn: 'SMTPS 465', hintZh: '163 Mail SMTPS (465)', hintEn: '163 Mail SMTPS (465)' },
    { host: 'smtp.mail.me.com', tone: 'warn', badgeZh: 'SMTPS 465', badgeEn: 'SMTPS 465', hintZh: 'iCloud SMTPS (465)', hintEn: 'iCloud SMTPS (465)' },
  ],
  'imap-starttls': [
    { host: 'imap.qq.com', tone: 'warn', badgeZh: 'IMAP 143', badgeEn: 'IMAP 143', hintZh: 'QQ Mail IMAP STARTTLS (143)', hintEn: 'QQ Mail IMAP STARTTLS (143)' },
    { host: 'imap.163.com', tone: 'warn', badgeZh: 'IMAP 143', badgeEn: 'IMAP 143', hintZh: '163 Mail IMAP STARTTLS (143)', hintEn: '163 Mail IMAP STARTTLS (143)' },
    { host: 'imap.yandex.com', tone: 'warn', badgeZh: 'IMAP 143', badgeEn: 'IMAP 143', hintZh: 'Yandex IMAP STARTTLS (143)', hintEn: 'Yandex IMAP STARTTLS (143)' },
  ],
  imaps: [
    { host: 'imap.gmail.com', tone: 'safe', badgeZh: 'IMAPS 993', badgeEn: 'IMAPS 993', hintZh: 'Gmail IMAPS (993)', hintEn: 'Gmail IMAPS (993)' },
    { host: 'imap.qq.com', tone: 'warn', badgeZh: 'IMAPS 993', badgeEn: 'IMAPS 993', hintZh: 'QQ Mail IMAPS (993)', hintEn: 'QQ Mail IMAPS (993)' },
    { host: 'imap.163.com', tone: 'warn', badgeZh: 'IMAPS 993', badgeEn: 'IMAPS 993', hintZh: '163 Mail IMAPS (993)', hintEn: '163 Mail IMAPS (993)' },
    { host: 'imap.mail.me.com', tone: 'warn', badgeZh: 'IMAPS 993', badgeEn: 'IMAPS 993', hintZh: 'iCloud IMAPS (993)', hintEn: 'iCloud IMAPS (993)' },
  ],
  pop3s: [
    { host: 'pop.gmail.com', tone: 'safe', badgeZh: 'POP3S 995', badgeEn: 'POP3S 995', hintZh: 'Gmail POP3S (995)', hintEn: 'Gmail POP3S (995)' },
    { host: 'pop.qq.com', tone: 'warn', badgeZh: 'POP3S 995', badgeEn: 'POP3S 995', hintZh: 'QQ Mail POP3S (995)', hintEn: 'QQ Mail POP3S (995)' },
    { host: 'pop.163.com', tone: 'warn', badgeZh: 'POP3S 995', badgeEn: 'POP3S 995', hintZh: '163 Mail POP3S (995)', hintEn: '163 Mail POP3S (995)' },
  ],
};

export const QUICK_DOMAINS: readonly string[] = QUICK_EXAMPLE_SITES.map((s) => s.host);

export const SCAN_PROTOCOLS: ScanProtocolDef[] = [
  {
    id: 'https',
    label: 'HTTPS (443)',
    shortLabel: 'HTTPS',
    port: '443',
    prefix: 'https://',
    placeholder: DEFAULT_SCAN_HOST,
    examples: QUICK_EXAMPLE_SITES.map((s) => s.host),
  },
  {
    id: 'dot',
    label: 'DoT (853)',
    shortLabel: 'DoT',
    port: '853',
    prefix: 'dot://',
    placeholder: 'dns.google',
    examples: ['dns.google', 'dns.quad9.net', 'one.one.one.one'],
  },
  {
    id: 'doq',
    label: 'DoQ (853)',
    shortLabel: 'DoQ',
    port: '853',
    prefix: 'doq://',
    placeholder: 'dns.adguard-dns.com',
    examples: ['dns.adguard-dns.com', 'dns.nextdns.io'],
  },
  {
    id: 'smtp-starttls',
    label: 'SMTP STARTTLS (587)',
    shortLabel: 'SMTP',
    port: '587',
    prefix: 'smtp://',
    placeholder: 'smtp.gmail.com',
    examples: ['smtp.gmail.com', 'smtp.qq.com', 'smtp.mail.me.com'],
  },
  {
    id: 'smtps',
    label: 'SMTPS (465)',
    shortLabel: 'SMTPS',
    port: '465',
    prefix: 'smtps://',
    placeholder: 'smtp.gmail.com',
    examples: ['smtp.gmail.com', 'smtp.qq.com', 'smtp.mail.me.com'],
  },
  {
    id: 'imap-starttls',
    label: 'IMAP STARTTLS (143)',
    shortLabel: 'IMAP',
    port: '143',
    prefix: 'imap://',
    placeholder: 'imap.qq.com',
    examples: ['imap.qq.com', 'imap.163.com'],
  },
  {
    id: 'imaps',
    label: 'IMAPS (993)',
    shortLabel: 'IMAPS',
    port: '993',
    prefix: 'imaps://',
    placeholder: 'imap.gmail.com',
    examples: ['imap.gmail.com', 'imap.qq.com', 'imap.mail.me.com'],
  },
  {
    id: 'pop3s',
    label: 'POP3S (995)',
    shortLabel: 'POP3S',
    port: '995',
    prefix: 'pop3s://',
    placeholder: 'pop.gmail.com',
    examples: ['pop.gmail.com', 'pop.qq.com'],
  },
];

const ZH_HIDDEN_PROTOCOLS = new Set(['dot', 'doq']);

export function getScanProtocols(lang: Lang): ScanProtocolDef[] {
  if (lang === 'zh') {
    return SCAN_PROTOCOLS.filter((p) => !ZH_HIDDEN_PROTOCOLS.has(p.id));
  }
  return SCAN_PROTOCOLS;
}

const C27_AFFECTED = new Set(['affected_all_paths', 'observed_p256_ca']);
const C27_PARTIAL = new Set(['affected_partial_paths']);
const C27_CLEAR = new Set(['not_affected_verified']);

/**
 * Shared tone computation for Homepage & AI-Era scanners:
 * - danger: middlebox PQC intolerance OR (no PQC AND Chrome 2027 affected/partial)
 * - warn:   no PQC (Chrome 2027 OK/unverified) OR (PQC active AND Chrome 2027 affected/partial/unverified)
 * - safe:   PQC active AND Chrome 2027 explicitly verified clear (not_affected_verified)
 */
export function computeOverallScanTone(input: {
  hasPqc: boolean;
  chrome2027Status?: string | null;
  pqcMiddleboxIntolerance?: boolean;
}): ScanTone {
  if (input.pqcMiddleboxIntolerance) return 'danger';
  const c27 = input.chrome2027Status || 'unknown';
  const c27Risk = C27_AFFECTED.has(c27) || C27_PARTIAL.has(c27);
  if (!input.hasPqc && c27Risk) return 'danger';
  if (!input.hasPqc || c27Risk || !C27_CLEAR.has(c27)) return 'warn';
  return 'safe';
}

export function computeChrome2027Tone(
  status?: string | null,
  leafExpiresBeforeEnforcement?: boolean,
  mode: 'policy' | 'march' = 'policy'
): ScanTone {
  const st = status || 'unknown';
  if (C27_CLEAR.has(st)) return 'safe';
  if (C27_AFFECTED.has(st)) {
    if (mode === 'march' && leafExpiresBeforeEnforcement) return 'warn';
    return 'danger';
  }
  return 'warn';
}

const LIFECYCLE_DANGER = new Set(['expired', 'not_yet_valid', 'invalid_validity', 'non_compliant_at_issuance']);
const LIFECYCLE_WARN = new Set(['ready_200d', 'legacy_pre_2026_03_15', 'unknown']);
const LIFECYCLE_SAFE = new Set(['ready_47d', 'ready_100d']);

export function computeLifecycleTone(
  lifecycleStatus?: string | null,
  chrome2027Status?: string | null
): ScanTone {
  const lc = lifecycleStatus || 'unknown';
  const c27 = chrome2027Status || 'unknown';
  if (LIFECYCLE_DANGER.has(lc) || C27_AFFECTED.has(c27)) {
    return 'danger';
  }
  if (LIFECYCLE_WARN.has(lc) || C27_PARTIAL.has(c27)) {
    return 'warn';
  }
  if (LIFECYCLE_SAFE.has(lc)) {
    return 'safe';
  }
  return 'warn';
}

export function computeBrowserTlsTone(evidenceState?: string | null, pqcNegotiated?: boolean): ScanTone {
  if (evidenceState === 'verified_edge_header') {
    return pqcNegotiated ? 'safe' : 'danger';
  }
  return 'warn';
}
