import type { APIRoute } from 'astro';
import observatoryData from '../../../../data/observatory-latest.json';
import vendorsData from '../../../../data/vendors.json';
import {
  formatObservedDate,
  isObservationStale,
  renderStatusBadgeSvg,
  type BadgeTone,
} from '../../../lib/badgeSvg';
import { validateQueryParams } from '../../../lib/apiQueryGuard';

const ALLOWED_PARAMS = new Set(['host', 'metric']);

interface BadgeRecord {
  host: string;
  scannedAt: string;
  negotiatedGroup: string;
  isHybridMlKem: boolean;
  isPureMlKem: boolean;
  chrome2027Status: string;
  lifecycleStatus: string;
  issuedValidityDays: number;
}

const HOST_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// Build a prototype-safe Map strictly from public static datasets (never reads private user /api/scan cache)
const PUBLIC_RECORD_MAP = new Map<string, BadgeRecord>();

for (const s of observatoryData.samples) {
  if (s.status !== 'ok') continue;
  const host = String(s.host || '').toLowerCase();
  if (!host) continue;
  PUBLIC_RECORD_MAP.set(host, {
    host,
    scannedAt: s.scannedAt || observatoryData.metadata.generatedAt,
    negotiatedGroup: s.negotiatedGroup || '',
    isHybridMlKem: Boolean(s.isHybridMlKem),
    isPureMlKem: Boolean((s as Record<string, unknown>).isPureMlKem),
    chrome2027Status: s.chrome2027Status || 'unknown',
    lifecycleStatus: s.lifecycleStatus || 'unknown',
    issuedValidityDays: Number(s.issuedValidityDays || 0),
  });
}

for (const v of vendorsData.vendors) {
  const obs = v.observedEndpoint;
  if (!obs?.host) continue;
  const host = String(obs.host).toLowerCase();
  if (!PUBLIC_RECORD_MAP.has(host)) {
    PUBLIC_RECORD_MAP.set(host, {
      host,
      scannedAt: obs.scannedAt,
      negotiatedGroup: obs.negotiatedGroup || '',
      isHybridMlKem: Boolean(obs.isHybridMlKem),
      isPureMlKem: Boolean((obs as Record<string, unknown>).isPureMlKem),
      chrome2027Status: obs.chrome2027Status || 'unknown',
      lifecycleStatus: obs.lifecycleStatus || 'unknown',
      issuedValidityDays: Number(obs.issuedValidityDays || 0),
    });
  }
}

const SANDBOX_SVG_HEADERS = {
  'Content-Type': 'image/svg+xml; charset=utf-8',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
  'X-Content-Type-Options': 'nosniff',
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'X-Robots-Tag': 'noindex',
};

export const GET: APIRoute = async ({ url }) => {
  const paramErr = validateQueryParams(url.searchParams, ALLOWED_PARAMS, { host: 256, metric: 32 });
  if (paramErr) {
    const svg = renderStatusBadgeSvg('UpdateTLS', 'invalid query', 'neutral');
    return new Response(svg, {
      status: 400,
      headers: { ...SANDBOX_SVG_HEADERS, 'Cache-Control': 'no-store' },
    });
  }

  const rawHost = (url.searchParams.get('host') ?? '').trim().toLowerCase().replace(/\.$/, '');
  const metric = (url.searchParams.get('metric') ?? 'pqc').trim().toLowerCase();

  if (!rawHost || rawHost.length > 253 || !HOST_REGEX.test(rawHost) || !['pqc', 'chrome2027', 'lifecycle'].includes(metric)) {
    const svg = renderStatusBadgeSvg('UpdateTLS', 'invalid query', 'neutral');
    return new Response(svg, {
      status: 400,
      headers: { ...SANDBOX_SVG_HEADERS, 'Cache-Control': 'no-store' },
    });
  }

  const label = metric === 'chrome2027' ? 'Chrome 2027' : metric === 'lifecycle' ? 'SC-081v3' : 'PQC TLS';
  const rec = PUBLIC_RECORD_MAP.get(rawHost);

  if (!rec) {
    const svg = renderStatusBadgeSvg(label, 'unscanned', 'neutral');
    return new Response(svg, {
      status: 200,
      headers: { ...SANDBOX_SVG_HEADERS, 'Cache-Control': 'no-store' },
    });
  }

  const dateTag = formatObservedDate(rec.scannedAt);
  const stale = isObservationStale(rec.scannedAt);

  if (stale) {
    const svg = renderStatusBadgeSvg(label, dateTag ? `stale ${dateTag}` : 'stale', 'neutral');
    return new Response(svg, {
      status: 200,
      headers: { ...SANDBOX_SVG_HEADERS, 'Cache-Control': 'public, max-age=300, s-maxage=3600' },
    });
  }

  let value = 'unknown';
  let tone: BadgeTone = 'neutral';

  if (metric === 'pqc') {
    if (rec.isPureMlKem || rec.isHybridMlKem) {
      value = `${rec.negotiatedGroup || 'ML-KEM'} ${dateTag}`.trim();
      tone = 'ok';
    } else {
      value = `${rec.negotiatedGroup || 'classical'} ${dateTag}`.trim();
      tone = 'warn';
    }
  } else if (metric === 'chrome2027') {
    if (rec.chrome2027Status === 'not_affected_verified') {
      value = `clear ${dateTag}`.trim();
      tone = 'ok';
    } else if (rec.chrome2027Status === 'affected_all_paths' || rec.chrome2027Status === 'observed_p256_ca') {
      value = `p256-ca risk ${dateTag}`.trim();
      tone = 'bad';
    } else if (rec.chrome2027Status === 'affected_partial_paths') {
      value = `partial risk ${dateTag}`.trim();
      tone = 'warn';
    } else {
      value = `unknown ${dateTag}`.trim();
      tone = 'neutral';
    }
  } else {
    if (rec.lifecycleStatus === 'ready_47d') {
      value = `${rec.issuedValidityDays}d 47d-ready ${dateTag}`.trim();
      tone = 'ok';
    } else if (rec.lifecycleStatus === 'ready_100d') {
      value = `${rec.issuedValidityDays}d 100d-ready ${dateTag}`.trim();
      tone = 'ok';
    } else if (rec.lifecycleStatus === 'ready_200d') {
      value = `${rec.issuedValidityDays}d 200d-cap ${dateTag}`.trim();
      tone = 'warn';
    } else {
      value = `${rec.lifecycleStatus} ${dateTag}`.trim();
      tone = 'neutral';
    }
  }

  const svg = renderStatusBadgeSvg(label, value, tone);
  const ts = Date.parse(rec.scannedAt);
  const remainingSec = Number.isNaN(ts) ? 0 : Math.max(0, Math.floor((ts + 30 * 86400 * 1000 - Date.now()) / 1000));
  const edgeTtl = Math.min(900, remainingSec);
  const browserTtl = Math.min(300, edgeTtl);
  return new Response(svg, {
    status: 200,
    headers: {
      ...SANDBOX_SVG_HEADERS,
      'Cache-Control': edgeTtl > 0 ? `public, max-age=${browserTtl}, s-maxage=${edgeTtl}` : 'no-store',
    },
  });
};
