import type { APIRoute } from 'astro';
import { MATRIX_ITEMS } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const lines = [
    '# UpdateTLS',
    '',
    '> The Open-Source Cryptographic Readiness Platform powered by a unified Go 1.27 engine (CGO_ENABLED=0). Detect, assess, upgrade, and verify your infrastructure for the post-quantum era.',
    '',
    '## Core Tools',
    `- [Live TLS Observation (EN)](${base}/en/): Single-resolution pinned-IP Go 1.27 TLS 1.3 hybrid ML-KEM, pure MLKEM1024, and Chrome Root Store v45 trust-path observation.`,
    `- [Live TLS Observation (ZH)](${base}/zh/): 中文实时后量子 TLS 握手观测（混合 ML-KEM + 纯 MLKEM1024）与 Chrome 2027 信任路径检查。`,
    `- [Chrome 2027 P-256 CA Compatibility Checker (EN)](${base}/en/chrome-2027/): Verified trust-path check against embedded Chrome Root Store v45 (95 roots) for Chrome’s planned March 15, 2027 ECDSA P-256 CA distrust.`,
    `- [Chrome 2027 证书兼容检测 (ZH)](${base}/zh/chrome-2027/): 基于内置 Chrome Root Store v45 真实构建 VerifiedChains，排查 2027-03-15 ECDSA P-256 CA 停信影响。`,
    `- [PQC Compatibility Matrix (EN)](${base}/en/matrix/): Linux distro packaging facts for Debian 11–13, Rocky Linux 8–10, Ubuntu 20.04–26.04, OpenSSL 3.5, Go 1.27, Nginx, Caddy & OpenSSH.`,
    `- [Safe Upgrade Config Recipes](${base}/en/generator/): Tested config diffs, syntax pre-flight checks, and rollback commands.`,
    `- [Offline Go 1.27 CLI & CBOM 1.7 Workbench](${base}/en/audit/): Zero-telemetry offline host probe (CycloneDX 1.7 default + 1.6 compat) with browser-local Before/After Diff and external CBOM import (Trivy / CBOMkit / cdxgen).`,
    `- [2027–2035 PQC Roadmap](${base}/en/roadmap/): NIST IR 8547, Chrome March 15, 2027 P-256 CA policy, and Let’s Encrypt MTC tracking.`,
    '',
    '## Public JSON API',
    `- [Matrix JSON API](${base}/api/v1/matrix): Machine-readable compatibility dataset (${MATRIX_ITEMS.length} tracked products & distros, filterable by category/product/status/verified).`,
    `- [TLS Policies JSON API](${base}/api/v1/policies): TLSRef-style declarative security policies & 10-distro empirical evidence metadata.`,
    '',
    '## Tracked Products & Distros',
    ...MATRIX_ITEMS.map((item) => `- [${item.name}](${base}/en/matrix/${item.slug}/): ${item.summary.en}`),
  ];

  return new Response(lines.join('\n') + '\n', {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
