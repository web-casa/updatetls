---
id: kylin-v10-sp3
kind: distro
status: published
topic: distros
title: Kylin Linux Advanced Server V10 SP3
description: "Mainstream Chinese government/finance enterprise OS (Kunpeng/Phytium/Hygon/Loongson): ships OpenSSL 1.1.1f (SP3 baseline, GM patches vary by build) without native FIPS 203 ML-KEM; run updatetls probe to verify exact host libraries."
summary: "Mainstream Chinese government/finance enterprise OS (Kunpeng/Phytium/Hygon/Loongson): ships OpenSSL 1.1.1f (SP3 baseline, GM patches vary by build) without native FIPS 203 ML-KEM; run updatetls probe to verify exact host libraries."
evidence: official
aliases:
  - kylin-v10-sp3
  - kylin-v10
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: kylin-v11
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: tongsuo
sources:
  - src-kylin-v10-sp3
gotcha: "Kylin V10 SP3 ships OpenSSL 1.1.1f (exact GM patches vary across commercial build dates and CPU architectures) and OpenSSH 8.2p1; neither supports native FIPS 203 ML-KEM. Never inject ML-KEM directives into stock Nginx/Apache/sshd."
upgradePath: "Keep system OpenSSL 1.1.1f unchanged; use Tongsuo 8.5+ for GB/T 38636 TLCP 1.1 / RFC 8998 compliance, run pure-Go static binaries (including linux/arm64 & linux/loong64) for international ML-KEM edges, and evaluate Kylin V11."
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Not supported in stock OpenSSL 1.1.1f / OpenSSH 8.2p1 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock V10 SP3 RPMs
capabilities:
  mlKemTls: Unsupported in stock OpenSSL 1.1.1f (use Go 1.27 / Envoy / Traefik)
  mlDsaSig: Unsupported in stock OpenSSL 1.1.1f
  x509MlDsa: Unsupported in stock OpenSSL 1.1.1f
  mtcSupport: Unsupported
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./kylin-v10-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:kylinos:kylin_linux_advanced_server:v10_sp3
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: Commercial V10 SP3 baseline ships OpenSSL 1.1.1f & OpenSSH 8.2p1 across x86_64/Kunpeng/Phytium/LoongArch64; verify exact host packages & /proc/crypto live
distroRows:
  - target: OpenSSL (V10 SP3 stock)
    version: 1.1.1f
    status: unsupported
    note:
      en: Classical OpenSSL 1.1.1f; no native FIPS 203 ML-KEM
      zh: 默认 OpenSSL 1.1.1f；无原生 FIPS 203 ML-KEM
  - target: OpenSSH
    version: 8.2p1
    status: unsupported
    note:
      en: Pre-9.0 OpenSSH; classical KEX only
      zh: 低于 9.0 版本，仅支持经典密钥交换
  - target: Tongsuo 8.5 / Go 1.27
    version: Standalone
    status: default
    note:
      en: Static Go 1.27 runs on x86_64/ARM64/LoongArch64; Tongsuo provides TLCP 1.1 & RFC 8998
      zh: 静态 Go 1.27 支持海光/鲲鹏/飞腾/龙芯；Tongsuo 提供 TLCP 1.1 与 RFC 8998
---

## PQC readiness assessment

:::claim{level=official source=src-kylin-v10-sp3}
Kylin Linux Advanced Server V10 SP3 is widely deployed on domestic Chinese server CPUs (Kunpeng, Phytium, Hygon, Zhaoxin, and Loongson). Its stock OpenSSL 1.1.1f and OpenSSH 8.2p1 baseline does not include native NIST FIPS 203 ML-KEM, so international PQC requires standalone modern TLS stacks while GM/T commercial crypto is tracked separately via Tongsuo/openHiTLS and live MiPing verification.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Not supported in stock OpenSSL 1.1.1f / OpenSSH 8.2p1` |
| Default enabled | `Not supported in stock V10 SP3 RPMs` |
| ML-KEM (TLS 1.3) | Unsupported in stock OpenSSL 1.1.1f (use Go 1.27 / Envoy / Traefik) |
| ML-DSA signatures | Unsupported in stock OpenSSL 1.1.1f |
| X.509 / Certificates | Unsupported in stock OpenSSL 1.1.1f |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Commercial Kylin V10 SP3 images vary across build dates and architecture editions (e.g., Kunpeng vs LoongArch64). Always inspect `/proc/crypto`, mapped libraries, and live endpoints using `updatetls probe --policy gmt-tlcp`.

## Upgrade & migration path

Use [[tongsuo]] 8.5+ for GB/T 38636 TLCP 1.1 / RFC 8998 gateways, deploy pure-Go [[go-1-27]] binaries (`linux/amd64`, `linux/arm64`, `linux/loong64`) for international ML-KEM, and track [[kylin-v11]] and [[openeuler-24-03-lts]].
