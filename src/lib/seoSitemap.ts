export const STATIC_SITEMAP_PATHS = [
  '',
  'march-2027',
  'ai-era-security',
  'chrome-2027',
  'chrome-2027/leaf-vs-ca',
  'chrome-2027/check-chain',
  'certificate-readiness',
  'observatory',
  'reports',
  'reports/2026-12-14',
  'benchmarks',
  'vendors',
  'vendors/cloudflare',
  'vendors/google-cloud',
  'vendors/aws',
  'vendors/microsoft',
  'vendors/tencent-cloud',
  'vendors/alibaba-cloud',
  'vendors/huawei-cloud',
  'vendors/akamai',
  'vendors/fastly',
  'vendors/apple',
  'guides/nist-ir-8547',
  'docs',
  'docs/guides/legacy-os-custom-openssl',
  'docs/guides/nginx-pqc-troubleshooting',
  'docs/guides/acme-short-lived-cert-automation',
  'docs/guides/cloud-cdn-pqc-edge-to-origin',
  'docs/guides/gm-tlcp-dual-cert-troubleshooting',
  'docs/guides/global-china-pqc-tls-observatory-report',
  'docs/glossary',
  'docs/graph',
  'docs/methodology',
  'matrix',
  'generator',
  'audit',
  'project',
  'browser',
  'gm',
  'fleet',
  'roadmap',
] as const;

export interface SitemapMatrixLike {
  slug?: string;
  category?: string;
  docPath?: string;
  evidence?: {
    verifiedAt?: string;
  };
}

export function resolveDocHrefForItem(
  item: { slug: string; category: string; docPath?: string },
  lang: 'en' | 'zh'
): string {
  const fallbackTopic =
    item.category === 'distro'
      ? 'distros'
      : item.category === 'library'
        ? 'libraries'
        : item.category === 'webserver'
          ? 'webservers'
          : item.category === 'ssh-proxy'
            ? 'ssh-proxies'
            : item.category === 'runtime-db'
              ? 'runtimes-dbs'
              : 'edge-clients';
  const fallback = `${fallbackTopic}/${item.slug}`;
  const clean = (item.docPath ?? fallback).replace(/^\/+|\/+$/g, '').replace(/^docs\/?/, '');
  const safeClean = /^[a-z0-9-]+(?:\/[a-z0-9-]+)*$/.test(clean) ? clean : fallback;
  return `/${lang}/docs/${safeClean}/`;
}

export interface SitemapEntry {
  loc: string;
  lastmod?: string;
}

const KNOWN_STATIC_LASTMOD: Partial<Record<(typeof STATIC_SITEMAP_PATHS)[number], string>> = {
  'benchmarks': '2026-12-12',
  'docs/guides/legacy-os-custom-openssl': '2026-12-12',
  'docs/guides/nginx-pqc-troubleshooting': '2026-12-12',
  'docs/guides/acme-short-lived-cert-automation': '2026-12-12',
  'docs/guides/cloud-cdn-pqc-edge-to-origin': '2026-12-12',
  'docs/guides/gm-tlcp-dual-cert-troubleshooting': '2026-12-12',
  'docs/guides/global-china-pqc-tls-observatory-report': '2026-12-14',
  'reports': '2026-12-14',
  'reports/2026-12-14': '2026-12-14',
  'guides/nist-ir-8547': '2026-12-12',
};

export function escapeXml(value: string): string {
  return value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function getLatestSiteLastmod(items: readonly SitemapMatrixLike[]): string {
  let latest = '2026-12-12';
  for (const item of items) {
    const d = item.evidence?.verifiedAt;
    if (typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d) && d > latest) {
      latest = d;
    }
  }
  return latest;
}

export function buildLocaleSitemapEntries<T extends SitemapMatrixLike>(
  base: string,
  lang: 'en' | 'zh',
  items: readonly T[],
  docHrefForItem: (item: T, lang: 'en' | 'zh') => string
): SitemapEntry[] {
  const staticEntries: SitemapEntry[] = STATIC_SITEMAP_PATHS.map((p) => {
    const lastmod = KNOWN_STATIC_LASTMOD[p];
    return {
      loc: p ? `${base}/${lang}/${p}/` : `${base}/${lang}/`,
      ...(lastmod ? { lastmod } : {}),
    };
  });

  // Do not equate upstream source verification date (`verifiedAt`) with page content `<lastmod>`.
  // Only emit `<lastmod>` when a true content modification date is tracked.
  const itemEntries: SitemapEntry[] = items.map((item) => ({
    loc: `${base}${docHrefForItem(item, lang)}`,
  }));

  return [...staticEntries, ...itemEntries];
}

export function renderUrlsetXml(entries: readonly SitemapEntry[]): string {
  const rows = entries.map((e) => {
    const locXml = `<loc>${escapeXml(e.loc)}</loc>`;
    const modXml = e.lastmod ? `<lastmod>${escapeXml(e.lastmod)}</lastmod>` : '';
    return `  <url>${locXml}${modXml}</url>`;
  });
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${rows.join('\n')}
</urlset>`;
}

export function renderSitemapIndexXml(sitemaps: ReadonlyArray<{ loc: string; lastmod?: string }>): string {
  const rows = sitemaps.map((s) => {
    const modXml = s.lastmod ? `\n    <lastmod>${escapeXml(s.lastmod)}</lastmod>` : '';
    return `  <sitemap>\n    <loc>${escapeXml(s.loc)}</loc>${modXml}\n  </sitemap>`;
  });
  return `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${rows.join('\n')}
</sitemapindex>`;
}
