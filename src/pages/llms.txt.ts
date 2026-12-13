import type { APIRoute } from 'astro';
import { MATRIX_ITEMS, docHrefForItem } from '../data/pqcMatrixBilingual';
import { normalizeSiteBase } from '../i18n/config';
import vendorsData from '../../data/vendors.json';
import observatoryData from '../../data/observatory-latest.json';
import benchmarksData from '../../data/benchmarks-latest.json';

export const GET: APIRoute = async ({ site, url }) => {
  const base = normalizeSiteBase(site, url.origin);
  const vendorCount = vendorsData.vendors.length;
  const obsSample = observatoryData.metadata.targetCount;
  const obsEvaluated = observatoryData.metadata.evaluatedCount;
  const benchStacks = benchmarksData.metadata.stacksTested;
  const benchCases = benchmarksData.metadata.totalMeasuredCases;
  const lines = [
    '# UpdateTLS',
    '',
    '> The Open-Source Cryptographic Readiness Platform powered by a unified Go 1.27.5 engine (CGO_ENABLED=0). Detect, assess, upgrade, and verify your infrastructure for the post-quantum era.',
    '',
    '## Core Tools',
    `- [Live TLS Observation (EN)](${base}/en/): Single-resolution pinned-IP Go 1.27.5 TLS 1.3 hybrid ML-KEM, pure MLKEM1024, UDP HTTP/3 QUIC (quic-go), and Chrome Root Store v45 trust-path observation.`,
    `- [Live TLS Observation (ZH)](${base}/zh/): 中文实时后量子 TLS 握手观测（TCP 混合/纯 ML-KEM + UDP HTTP/3 QUIC）与 Chrome 2027 信任路径检查。`,
    `- [Will My Website Still Open in March 2027? (EN)](${base}/en/march-2027/): Plain-English site-owner self-check and 3-scenario fix playbook for Chrome 164+ March 15, 2027 ECDSA P-256 CA distrust.`,
    `- [我的网站 2027 年 3 月还打得开吗？ (ZH)](${base}/zh/march-2027/): 面向站长的 2027-03-15 Chrome 证书停信 3 秒白话自查与分场景无痛修复清单。`,
    `- [Is My Website Traffic Still Safe in the AI Era? (EN)](${base}/en/ai-era-security/): Plain-English Harvest-Now-Decrypt-Later (HNDL) traffic security scorecard and 10-minute free hybrid PQC upgrade paths.`,
    `- [我的网站通信在 AI 时代还安全吗？ (ZH)](${base}/zh/ai-era-security/): AI 与后量子时代网站/API 抗截获回溯解密一键体检与 10 分钟免费加固路线。`,
    `- [Bilingual PQC Knowledge Base Wiki (EN)](${base}/en/docs/): Evidence-driven Starlight Wiki with machine-readable version ranges, Pagefind offline search, A–Z Glossary (${base}/en/docs/glossary/), Knowledge Graph (${base}/en/docs/graph/), Methodology (${base}/en/docs/methodology/), and plain-Markdown \`.md\` twins.`,
    `- [双语后量子安全知识库 Wiki (ZH)](${base}/zh/docs/): 含机器可读版本区间、Pagefind 中文离线检索、A–Z 索引（${base}/zh/docs/glossary/）、知识关系图谱（${base}/zh/docs/graph/）与 \`.md\` 纯文本副本。`,
    `- [Chrome 2027 P-256 CA Compatibility Checker (EN)](${base}/en/chrome-2027/): Verified trust-path check against embedded Chrome Root Store v45 (95 roots, anchor-constraint aware) for Chrome’s planned March 15, 2027 ECDSA P-256 CA distrust.`,
    `- [Certificate Lifecycle Readiness (200d / 100d / 47d) (EN)](${base}/en/certificate-readiness/): CA/Browser Forum Ballot SC-081v3 validity cap checker (RFC 5280 inclusive semantics), DCV reuse timeline, and ACME automation checklist.`,
    `- [证书生命周期就绪度专题（200天/100天/47天） (ZH)](${base}/zh/certificate-readiness/): 对照 CA/B Forum Ballot SC-081v3 核验站点证书签发周期、DCV 复用期缩减与 ACME 自动化自查清单。`,
    `- [Guide: P-256 Leaf vs CA Keys (EN)](${base}/en/chrome-2027/leaf-vs-ca/): Why Chrome 164+ blocks ECDSA P-256 CA keys separately from subscriber leaf keys.`,
    `- [Guide: Audit Your Chain via CLI (EN)](${base}/en/chrome-2027/check-chain/): Hands-on OpenSSL, UpdateTLS CLI & ZLint commands for verifying Chrome 2027 chains.`,
    `- [Guide: NIST IR 8547 Migration Playbook (EN)](${base}/en/guides/nist-ir-8547/): Oct 2026 NIST IR 8547 deadlines (2030/2035), ML-KEM-768 deployment, RHEL/Rocky 9 crypto-policies pitfalls & CLI policy verification.`,
    `- [Guide: NIST IR 8547 后量子迁移实战指南 (ZH)](${base}/zh/guides/nist-ir-8547/): 详解 NIST IR 8547 终稿时间表、ML-KEM-768 升级、Linux crypto-policies 实测避坑与离线合规审计。`,
    `- [Playbook: Post-Quantum TLS on Legacy Linux Without OS Upgrades (EN)](${base}/en/docs/guides/legacy-os-custom-openssl/) ([Markdown](${base}/en/docs/guides/legacy-os-custom-openssl.md)): OS × service decision matrix, ABI-isolated RPM/DEB repos (haproxy-awslc, CodeIT, GetPageSpeed), and static OpenSSL 3.5.6, AWS-LC & BoringSSL builds.`,
    `- [实战指南：旧版 Linux 免升系统隔离源与多密码栈编译 (ZH)](${base}/zh/docs/guides/legacy-os-custom-openssl/) ([Markdown](${base}/zh/docs/guides/legacy-os-custom-openssl.md)): OS × 服务快速决策表、haproxy-awslc / CodeIT / GetPageSpeed 隔离源与 OpenSSL 3.5.6 / AWS-LC / BoringSSL 编译手册。`,
    `- [Guide: Nginx Post-Quantum TLS & ML-KEM Troubleshooting (EN)](${base}/en/docs/guides/nginx-pqc-troubleshooting/) ([Markdown](${base}/en/docs/guides/nginx-pqc-troubleshooting.md)): Symptom-driven playbook for X25519MLKEM768 not negotiating, ssl_ecdh_curve unknown group errors, OpenSSL dynamic-link mismatches, CDN vs origin boundaries, and safe rollback.`,
    `- [实战指南：Nginx 后量子 TLS 与 ML-KEM 报错排查 (ZH)](${base}/zh/docs/guides/nginx-pqc-troubleshooting/) ([Markdown](${base}/zh/docs/guides/nginx-pqc-troubleshooting.md)): 面向 X25519MLKEM768 未生效、ssl_ecdh_curve 报错、OpenSSL 动态链接错位与 CDN 边缘误判的排错与回滚手册。`,
    `- [Guide: 100-Day & 47-Day Certificate Renewal Automation (EN)](${base}/en/docs/guides/acme-short-lived-cert-automation/) ([Markdown](${base}/en/docs/guides/acme-short-lived-cert-automation.md)): SC-081v3 Certbot and acme.sh automation playbook covering HTTP-01/DNS-01, systemd timers, zero-downtime reloads, monitoring, and failure drills.`,
    `- [实战指南：100 天 / 47 天短周期证书自动续签实战 (ZH)](${base}/zh/docs/guides/acme-short-lived-cert-automation/) ([Markdown](${base}/zh/docs/guides/acme-short-lived-cert-automation.md)): 面向 SC-081v3 的 Certbot 与 acme.sh 自动续签、DNS-01 验证、无缝 reload、监控告警与故障演练指南。`,
    `- [Guide: Cloud CDN Post-Quantum TLS Edge vs. Origin (EN)](${base}/en/docs/guides/cloud-cdn-pqc-edge-to-origin/) ([Markdown](${base}/en/docs/guides/cloud-cdn-pqc-edge-to-origin.md)): Configure and independently verify browser-to-edge and edge-to-origin post-quantum TLS on Cloudflare, AWS CloudFront/ALB, and Alibaba Cloud ESA.`,
    `- [实战指南：云厂商 CDN 后量子 TLS 边缘与源站配置 (ZH)](${base}/zh/docs/guides/cloud-cdn-pqc-edge-to-origin/) ([Markdown](${base}/zh/docs/guides/cloud-cdn-pqc-edge-to-origin.md)): 详解 Cloudflare、AWS CloudFront/ALB 与阿里云 ESA 的边缘与回源两段独立配置、排错及核验方法。`,
    `- [Guide: GM/T TLCP 1.1 Dual-Certificate vs. RFC 8998 Troubleshooting (EN)](${base}/en/docs/guides/gm-tlcp-dual-cert-troubleshooting/) ([Markdown](${base}/en/docs/guides/gm-tlcp-dual-cert-troubleshooting.md)): Compare GM/T 0024 TLCP 1.1 dual-cert gateways against RFC 8998 TLS 1.3 SM2/SM3/SM4 suites and troubleshoot Tongsuo/openHiTLS deployments.`,
    `- [实战指南：国密 TLCP 1.1 双证书与 RFC 8998 对比及排错 (ZH)](${base}/zh/docs/guides/gm-tlcp-dual-cert-troubleshooting/) ([Markdown](${base}/zh/docs/guides/gm-tlcp-dual-cert-troubleshooting.md)): 对比 GM/T 0024 TLCP 1.1 双证书与 RFC 8998 套件，覆盖 Nginx-Tongsuo 常见排错与密评技术证据边界。`,
    `- [Report: 2026 Global Top 1,000 & China Curated 500 PQC TLS & TLCP Empirical Study (EN)](${base}/en/docs/guides/global-china-pqc-tls-observatory-report/) ([Markdown](${base}/en/docs/guides/global-china-pqc-tls-observatory-report.md)): Live handshake comparison of Global Tranco Top 1,000 vs. China Curated 500 (China Mainland direct) across ML-KEM, Chrome 2027, SC-081v3, HTTP/3, and GB/T 38636 TLCP 1.1.`,
    `- [深度报告：2026 全球 Top 1,000 与中国精选 500 网站后量子 TLS 与国密实测 (ZH)](${base}/zh/docs/guides/global-china-pqc-tls-observatory-report/) ([Markdown](${base}/zh/docs/guides/global-china-pqc-tls-observatory-report.md)): 对比全球 Top 1,000 与国内直连中国精选 500 站点的混合 ML-KEM、Chrome 2027、短周期证书与国密 TLCP 1.1 实测数据。`,
    `- [Shareable PQC Report — 2026-12-14 Test Edition (EN)](${base}/en/reports/2026-12-14/) / [2026年12月14日测试版本专题报告 (ZH)](${base}/zh/reports/2026-12-14/) | [PCafe Full Report HTML](${base}/reports/pqc-report-2026-12-14.html) | [PDF](${base}/reports/pqc-report-2026-12-14.pdf)`,
    `- [Chrome 2027 证书兼容检测 (ZH)](${base}/zh/chrome-2027/): 基于内置 Chrome Root Store v45 真实构建 VerifiedChains，排查 2027-03-15 ECDSA P-256 CA 停信影响。`,
    `- [PQC Compatibility Matrix (EN)](${base}/en/matrix/): Filterable comparison table for ${MATRIX_ITEMS.length} tracked Linux distros, cryptographic libraries, web servers, SSH, runtimes & GM/T stacks.`,
    `- [Global TLS & PQC Observatory (EN)](${base}/en/observatory/): Independent empirical study of reproducible Tranco Top ${obsSample.toLocaleString()} domains (${obsEvaluated} evaluated HTTPS hosts; ML-KEM, HTTP/3, Chrome 2027, SC-081v3) with open JSON/CSV dataset.`,
    `- [全球 TLS 与后量子观测站 (ZH)](${base}/zh/observatory/): 基于可复现 Tranco Top ${obsSample.toLocaleString()}（实测有效 HTTPS 站点 ${obsEvaluated} 个）的独立观测站，开放 JSON/CSV 研究数据集下载。`,
    `- [Global PQC Vendor Readiness Tracker (EN)](${base}/en/vendors/): Neutral tracker of ${vendorCount} major cloud, CDN, and platform vendors pairing official roadmaps with live endpoint observations.`,
    `- [全球云与基础设施厂商 PQC 就绪度追踪 (ZH)](${base}/zh/vendors/): 独立追踪 ${vendorCount} 家全球主流云与 CDN 厂商的官方 PQC 路线图与真实公网端点握手实测。`,
    `- [Post-Quantum TLS Handshake Benchmarks (EN)](${base}/en/benchmarks/): Bare-metal Intel Xeon E-2288G TLS 1.3 latency (P50/P95/P99), throughput, and exact wire-size benchmarks across ${benchStacks} stacks (${benchCases} verified cases) with open JSON/CSV dataset.`,
    `- [后量子 TLS 握手性能基准测试 (ZH)](${base}/zh/benchmarks/): 裸金属 Xeon E-2288G 实测 ${benchStacks} 套主流密码栈（${benchCases} 组有效样本）在 X25519 与 ML-KEM 下的延迟、吞吐与字节开销，开放 JSON/CSV 下载。`,
    `- [Safe Upgrade Config Recipes](${base}/en/generator/): Tested config diffs, syntax pre-flight checks, and rollback commands.`,
    `- [Offline Go 1.27.5 CLI & CBOM 1.7 Workbench](${base}/en/audit/): Zero-telemetry offline host probe (CycloneDX 1.7 default + 1.6 compat) with browser-local Before/After Diff and external CBOM import (Trivy / CBOMkit / cdxgen).`,
    `- [Verified One-Line Offline Probe Runner](${base}/probe.sh): Auditable POSIX shell runner (\`curl -fsSL ${base}/probe.sh | sh\`) with mandatory SHA-256 verification and automatic loopback encrypted port discovery.`,
    `- [Browser-Local Project Dependency Crypto Auditor (EN)](${base}/en/project/): 0-byte upload parser for go.mod, Cargo.lock, package-lock.json, requirements.txt, composer.lock & pom.xml with CycloneDX 1.7 CBOM export.`,
    `- [Browser PQC Check (EN)](${base}/en/browser/): Honest reverse-proxy TLS header verifier (never infers live negotiated curves from User-Agent).`,
    `- [GM/T & TLCP 1.1 Commercial Crypto Hub (EN)](${base}/en/gm/): GB/T 38636 TLCP dual-cert wire probe, verified Tongsuo 8.5.0 CGO adapter (TLCP 1.1 + RFC 8998 + curveSM2MLKEM768), China NGCC & Xinchuang tracking.`,
    `- [Zero-Upload Multi-Host & Container Fleet Workbench (EN)](${base}/en/fleet/): 100% browser-local fleet PQC aggregator for host probes and \`updatetls image-scan\` container reports with Markdown/CSV/JSON export.`,
    `- [Standards Tracker & Read-Only MCP (EN)](${base}/en/roadmap/): Structured NIST IR 8547, Chrome March 15 2027 P-256 CA, Let’s Encrypt MTC, UK NCSC, GB/T 38636 & China NGCC milestones plus built-in \`updatetls mcp\` server (12 read-only tools including \`evaluate_software_version\` and \`get_vendor_readiness\`).`,
    '',
    '## Public JSON API & Feeds',
    `- [Matrix JSON API](${base}/api/v1/matrix): Machine-readable compatibility dataset (${MATRIX_ITEMS.length} tracked products & distros, filterable by category/product/status/verified).`,
    `- [Version Range Evaluation API](${base}/api/v1/check-version?product=openssl&version=3.5.0): Machine-readable version range evaluator (\`?product=&version=&distro=&ecosystem=\`) isomorphic to \`updatetls check-version\` and MCP \`evaluate_software_version\`.`,
    `- [TLS Policies JSON API](${base}/api/v1/policies): TLSRef-style declarative security policies & 10-distro empirical evidence metadata.`,
    `- [Browser TLS Header Evidence API](${base}/api/v1/browser-tls): Reports edge-terminated TLS curve/protocol when behind a trusted proxy, or explicitly returns unverified_proxy_missing.`,
    `- [Global & China Observatory Open Dataset API](${base}/api/v1/observatory): Reproducible Global Tranco Top 1,000 (\`?dataset=global\`) and China Curated 500 (\`?dataset=cn\`) TLS/PQC/TLCP datasets (\`?format=json\` or \`?format=csv\`).`,
    `- [Global Vendor Readiness JSON API](${base}/api/v1/vendors): Filterable ${vendorCount}-vendor PQC roadmap & live observation dataset (\`?vendor=&category=&capability=\`).`,
    `- [PQC Performance Benchmarks API](${base}/api/v1/benchmarks): Bare-metal TLS 1.3 handshake latency, throughput & wire-size dataset (\`?format=json\` or \`?format=csv\`, filterable by \`stack\` / \`group\`).`,
    `- [Read-Only SVG Status Badge API](${base}/api/v1/badge?host=cloudflare.com&metric=pqc): Sandboxed embeddable SVG badges (\`metric=pqc|chrome2027|lifecycle\`) backed strictly by public static observation snapshots.`,
    `- [Standards Feeds](${base}/feeds/standards.json): Subscribable Standards Tracker in JSON Feed 1.1 (\`/feeds/standards.json\`), Atom 1.0 (\`/feeds/standards.xml\`), and RSS 2.0 (\`/feeds/standards.rss\`).`,
    '',
    '## Knowledge Base Articles & Plain-Markdown Twins (EN)',
    ...MATRIX_ITEMS.map((item) => {
      const href = docHrefForItem(item, 'en');
      const mdHref = `${href.replace(/\/$/, '')}.md`;
      return `- [${item.name}](${base}${href}) ([Markdown](${base}${mdHref})): ${item.summary.en}`;
    }),
    '',
    '## 中文知识库条目与纯 Markdown 副本 (ZH)',
    ...MATRIX_ITEMS.map((item) => {
      const href = docHrefForItem(item, 'zh');
      const mdHref = `${href.replace(/\/$/, '')}.md`;
      return `- [${item.name}](${base}${href}) ([Markdown](${base}${mdHref})): ${item.summary.zh}`;
    }),
  ];

  return new Response(lines.join('\n') + '\n', {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, s-maxage=3600',
    },
  });
};
