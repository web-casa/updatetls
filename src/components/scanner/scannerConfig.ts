export interface ScanProtocolDef {
  id: string;
  label: string;
  shortLabel: string;
  port: string;
  prefix: string;
  placeholder: string;
}

export const SCAN_PROTOCOLS: ScanProtocolDef[] = [
  { id: 'https', label: 'HTTPS (443)', shortLabel: 'HTTPS', port: '443', prefix: 'https://', placeholder: 'cloudflare.com' },
  { id: 'dot', label: 'DoT (853)', shortLabel: 'DoT', port: '853', prefix: 'dot://', placeholder: 'dns.google' },
  { id: 'doq', label: 'DoQ (853)', shortLabel: 'DoQ', port: '853', prefix: 'doq://', placeholder: 'dns.adguard-dns.com' },
  { id: 'smtp-starttls', label: 'SMTP STARTTLS (587)', shortLabel: 'SMTP', port: '587', prefix: 'smtp://', placeholder: 'smtp.gmail.com' },
  { id: 'smtps', label: 'SMTPS (465)', shortLabel: 'SMTPS', port: '465', prefix: 'smtps://', placeholder: 'smtp.gmail.com' },
  { id: 'imap-starttls', label: 'IMAP STARTTLS (143)', shortLabel: 'IMAP', port: '143', prefix: 'imap://', placeholder: 'imap.mail.me.com' },
  { id: 'imaps', label: 'IMAPS (993)', shortLabel: 'IMAPS', port: '993', prefix: 'imaps://', placeholder: 'imap.gmail.com' },
  { id: 'pop3s', label: 'POP3S (995)', shortLabel: 'POP3S', port: '995', prefix: 'pop3s://', placeholder: 'pop.gmail.com' },
];

export const QUICK_DOMAINS = ['cloudflare.com', 'google.com', 'github.com'] as const;
