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
    `- [Live TLS Observation (EN)](${base}/en/): Single-resolution pinned-IP Go 1.27 TLS 1.3 hybrid ML-KEM, pure MLKEM1024, UDP HTTP/3 QUIC (quic-go), and Chrome Root Store v45 trust-path observation.`,
    `- [Live TLS Observation (ZH)](${base}/zh/): 中文实时后量子 TLS 握手观测（TCP 混合/纯 ML-KEM + UDP HTTP/3 QUIC）与 Chrome 2027 信任路径检查。`,
    `- [Chrome 2027 P-256 CA Compatibility Checker (EN)](${base}/en/chrome-2027/): Verified trust-path check against embedded Chrome Root Store v45 (95 roots, anchor-constraint aware) for Chrome’s planned March 15, 2027 ECDSA P-256 CA distrust.`,
    `- [Guide: P-256 Leaf vs CA Keys (EN)](${base}/en/chrome-2027/leaf-vs-ca/): Why Chrome 164+ blocks ECDSA P-256 CA keys separately from subscriber leaf keys.`,
    `- [Guide: Audit Your Chain via CLI (EN)](${base}/en/chrome-2027/check-chain/): Hands-on OpenSSL, UpdateTLS CLI & ZLint commands for verifying Chrome 2027 chains.`,
    `- [Guide: NIST IR 8547 Migration Playbook (EN)](${base}/en/guides/nist-ir-8547/): Oct 2026 NIST IR 8547 deadlines (2030/2035), ML-KEM-768 deployment, RHEL/Rocky 9 crypto-policies pitfalls & CLI policy verification.`,
    `- [Guide: NIST IR 8547 后量子迁移实战指南 (ZH)](${base}/zh/guides/nist-ir-8547/): 详解 NIST IR 8547 终稿时间表、ML-KEM-768 升级、Linux crypto-policies 实测避坑与离线合规审计。`,
    `- [Chrome 2027 证书兼容检测 (ZH)](${base}/zh/chrome-2027/): 基于内置 Chrome Root Store v45 真实构建 VerifiedChains，排查 2027-03-15 ECDSA P-256 CA 停信影响。`,
    `- [PQC Compatibility Matrix (EN)](${base}/en/matrix/): Linux distro packaging facts for Debian 11–13, Rocky Linux 8–10, Ubuntu 20.04–26.04, OpenSSL 3.5, Go 1.27, Nginx, Caddy & OpenSSH.`,
    `- [Safe Upgrade Config Recipes](${base}/en/generator/): Tested config diffs, syntax pre-flight checks, and rollback commands.`,
    `- [Offline Go 1.27 CLI & CBOM 1.7 Workbench](${base}/en/audit/): Zero-telemetry offline host probe (CycloneDX 1.7 default + 1.6 compat) with browser-local Before/After Diff and external CBOM import (Trivy / CBOMkit / cdxgen).`,
    `- [Browser-Local Project Dependency Crypto Auditor (EN)](${base}/en/project/): 0-byte upload parser for go.mod, Cargo.lock, package-lock.json, requirements.txt, composer.lock & pom.xml with CycloneDX 1.7 CBOM export.`,
    `- [Browser PQC Check (EN)](${base}/en/browser/): Honest reverse-proxy TLS header verifier (never infers live negotiated curves from User-Agent).`,
    `- [GM/T & TLCP 1.1 Commercial Crypto Hub (EN)](${base}/en/gm/): GB/T 38636 TLCP dual-cert wire probe, opt-in CGO/Tongsuo NTLS adapter, RFC 8998, China NGCC & Xinchuang stack tracking.`,
    `- [Zero-Upload Multi-Host & Container Fleet Workbench (EN)](${base}/en/fleet/): 100% browser-local fleet PQC aggregator for host probes and \`updatetls image-scan\` container reports with Markdown/CSV/JSON export.`,
    `- [Standards Tracker & Read-Only MCP (EN)](${base}/en/roadmap/): Structured NIST IR 8547, Chrome March 15 2027 P-256 CA, Let’s Encrypt MTC, UK NCSC, GB/T 38636 & China NGCC milestones plus built-in \`updatetls mcp\` server (8 read-only tools).`,
    '',
    '## Public JSON API & Feeds',
    `- [Matrix JSON API](${base}/api/v1/matrix): Machine-readable compatibility dataset (${MATRIX_ITEMS.length} tracked products & distros, filterable by category/product/status/verified).`,
    `- [TLS Policies JSON API](${base}/api/v1/policies): TLSRef-style declarative security policies & 10-distro empirical evidence metadata.`,
    `- [Browser TLS Header Evidence API](${base}/api/v1/browser-tls): Reports edge-terminated TLS curve/protocol when behind a trusted proxy, or explicitly returns unverified_proxy_missing.`,
    `- [Standards Feeds](${base}/feeds/standards.json): Subscribable Standards Tracker in JSON Feed 1.1 (\`/feeds/standards.json\`), Atom 1.0 (\`/feeds/standards.xml\`), and RSS 2.0 (\`/feeds/standards.rss\`).`,
    '',
    '## Tracked Products & Distros',
    ...MATRIX_ITEMS.map((item) => `- [${item.name}](${base}/en/matrix/${item.slug}/): ${item.summary.en}`),
  ];

  return new Response(lines.join('\n') + '\n', {
    status: 200,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
