import type { APIRoute } from 'astro';
import { MATRIX_ITEMS } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const lines = [
    '# UpdateTLS',
    '',
    '> Free, open-source Post-Quantum TLS observation workbench powered by a unified Go 1.27 engine (CGO_ENABLED=0).',
    '',
    '## Core Tools',
    `- [Live TLS Observation (EN)](${base}/en/): Single-resolution pinned-IP Go 1.27 TLS 1.3 ML-KEM handshake & DER X.509 certificate path check.`,
    `- [Live TLS Observation (ZH)](${base}/zh/): 中文实时后量子 TLS 握手观测与 Chrome 2027 P-256 CA 检查。`,
    `- [PQC Compatibility Matrix (EN)](${base}/en/matrix/): Linux distro packaging facts for Debian 11–13, Rocky Linux 8–10, Ubuntu 20.04–26.04, OpenSSL 3.5, Go 1.27, Nginx, Caddy & OpenSSH.`,
    `- [Safe Upgrade Config Recipes](${base}/en/generator/): Tested config diffs, syntax pre-flight checks, and rollback commands.`,
    `- [Offline Go 1.27 CLI & Local Diff](${base}/en/audit/): Zero-telemetry offline host probe (runs on Rocky 8 / Ubuntu 20.04 / Debian 11–13) and browser-local Before/After Diff viewer.`,
    `- [2027–2035 PQC Roadmap](${base}/en/roadmap/): NIST IR 8547, Chrome March 15, 2027 P-256 CA policy, and Let’s Encrypt MTC tracking.`,
    '',
    '## Public JSON API',
    `- [Matrix JSON API](${base}/api/v1/matrix): Machine-readable compatibility dataset.`,
    '',
    '## Tracked Products & Distros',
    ...MATRIX_ITEMS.map((item) => `- [${item.name}](${base}/en/matrix/${item.slug}/): ${item.summary.en}`),
  ];

  return new Response(lines.join('\n') + '\n', {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
