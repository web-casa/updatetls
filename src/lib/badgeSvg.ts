export type BadgeTone = 'ok' | 'warn' | 'bad' | 'neutral';

const TONE_HEX: Record<BadgeTone, string> = {
  ok: '#1D8C00',
  warn: '#B45309',
  bad: '#C81E1E',
  neutral: '#555555',
};

const SAFE_TEXT_RE = /[^A-Za-z0-9. _/-]/g;

export function sanitizeBadgeText(raw: string, maxLen = 48): string {
  const cleaned = String(raw || '')
    .replace(SAFE_TEXT_RE, '-')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
  return cleaned || '-';
}

function escapeSvg(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function isObservationStale(scannedAtIso: string | undefined, nowMs: number = Date.now(), maxAgeDays = 30): boolean {
  if (!scannedAtIso) return true;
  const ts = Date.parse(scannedAtIso);
  if (Number.isNaN(ts)) return true;
  return nowMs - ts > maxAgeDays * 86400 * 1000;
}

export function formatObservedDate(scannedAtIso: string | undefined): string {
  if (!scannedAtIso) return '';
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(scannedAtIso);
  return m ? m[1] : '';
}

export function renderStatusBadgeSvg(labelRaw: string, valueRaw: string, tone: BadgeTone): string {
  const label = escapeSvg(sanitizeBadgeText(labelRaw, 32));
  const value = escapeSvg(sanitizeBadgeText(valueRaw, 48));
  const color = TONE_HEX[tone] ?? TONE_HEX.neutral;

  // Deterministic monospace-safe width estimation
  const leftW = Math.max(64, Math.round(label.length * 6.8 + 18));
  const rightW = Math.max(72, Math.round(value.length * 6.6 + 18));
  const totalW = leftW + rightW;
  const leftX = Math.round(leftW / 2);
  const rightX = Math.round(leftW + rightW / 2);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="22" role="img" aria-label="${label}: ${value}">
  <title>${label}: ${value}</title>
  <clipPath id="r"><rect width="${totalW}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="${leftW}" height="22" fill="#141414"/>
    <rect x="${leftW}" width="${rightW}" height="22" fill="${color}"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif" font-size="11" font-weight="700">
    <text x="${leftX}" y="15">${label}</text>
    <text x="${rightX}" y="15">${value}</text>
  </g>
</svg>`;
}
