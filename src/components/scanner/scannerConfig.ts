import type { Lang } from '../../i18n/config';

export interface ScanProtocolDef {
  id: string;
  label: string;
  shortLabel: string;
  port: string;
  prefix: string;
  placeholder: string;
  examples: string[];
}

export const SCAN_PROTOCOLS: ScanProtocolDef[] = [
  {
    id: 'https',
    label: 'HTTPS (443)',
    shortLabel: 'HTTPS',
    port: '443',
    prefix: 'https://',
    placeholder: 'cloudflare.com',
    examples: ['cloudflare.com', 'google.com', 'github.com'],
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

export const QUICK_DOMAINS = ['cloudflare.com', 'google.com', 'github.com'] as const;

const ZH_HIDDEN_PROTOCOLS = new Set(['dot', 'doq']);

export function getScanProtocols(lang: Lang): ScanProtocolDef[] {
  if (lang === 'zh') {
    return SCAN_PROTOCOLS.filter((p) => !ZH_HIDDEN_PROTOCOLS.has(p.id));
  }
  return SCAN_PROTOCOLS;
}
