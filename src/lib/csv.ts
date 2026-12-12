/**
 * RFC 4180 CSV helpers that strictly separate text fields (with spreadsheet
 * formula-injection neutralization) from finite numeric fields (which must
 * preserve negative numbers like -12.3 without turning them into text).
 */
export function csvText(val: unknown): string {
  const raw = val == null ? '' : String(val);
  const safe = /^(?:[\s\t]*[=+\-@]|[\t\r])/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function csvNumber(val: unknown): string {
  if (typeof val === 'number' && Number.isFinite(val)) {
    return String(val);
  }
  return '';
}

export function csvBoolean(val: unknown): string {
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  return '';
}

export function safeFilenameToken(val: unknown, fallback = 'latest'): string {
  const clean = String(val ?? '').replace(/[^A-Za-z0-9._-]/g, '');
  return clean || fallback;
}
