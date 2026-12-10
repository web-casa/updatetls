---
id: uos-server-20
kind: distro
status: published
topic: distros
title: UnionTech UOS Server 20 (1070e)
description: "Mainstream Chinese enterprise Linux server OS (1070e series across x86_64/ARM64/LoongArch64): ships OpenSSL 1.1.1/3.0 depending on edition without native FIPS 203 ML-KEM; run updatetls probe and deploy Tongsuo/Go tracks."
summary: "Mainstream Chinese enterprise Linux server OS (1070e series across x86_64/ARM64/LoongArch64): ships OpenSSL 1.1.1/3.0 depending on edition without native FIPS 203 ML-KEM; run updatetls probe and deploy Tongsuo/Go tracks."
evidence: official
aliases:
  - uos-server-20
  - uos-20
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: kylin-v10-sp3
  - type: related
    target: tongsuo
sources:
  - src-uos-server-20
gotcha: "UOS Server 20 editions (1060e/1070e, Euler vs Debian/Anolis bases) differ in default OpenSSL (1.1.1 vs 3.0.x) and OpenSSH (8.x vs 9.x). Never assume native ML-KEM without running `updatetls probe`."
upgradePath: "Keep system crypto libraries intact; deploy Tongsuo 8.5+ for GB/T 38636 TLCP 1.1 / RFC 8998 compliance and self-contained Go 1.27/Rustls/Envoy/Traefik binaries (`linux/amd64`, `linux/arm64`, `linux/loong64`) for international PQC."
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Not default in stock UOS Server 20 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock UOS Server 20 OpenSSL 1.1.1/3.0
capabilities:
  mlKemTls: Unsupported in stock OpenSSL 1.1.1/3.0 (use Go 1.27 / Envoy / Traefik)
  mlDsaSig: Via Tongsuo 8.5+ / Go 1.27
  x509MlDsa: Via Tongsuo 8.5+ / Go 1.27
  mtcSupport: Unsupported
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./uos20-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:uniontech:uos_server:20
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: Edition-dependent OpenSSL 1.1.1 / 3.0.x (no native FIPS 203 ML-KEM confirmed); run updatetls probe live to verify exact host libraries & /proc/crypto
distroRows:
  - target: OpenSSL (1070e stock)
    version: 1.1.1 / 3.0.x
    status: unsupported
    note:
      en: Edition-dependent legacy/3.0 OpenSSL without native ML-KEM
      zh: 随发行分支为 OpenSSL 1.1.1 或 3.0.x，均无原生 ML-KEM
  - target: OpenSSH
    version: 8.x / 9.x
    status: unsupported
    note:
      en: Verify exact version via ssh -V; 1070e Euler/EL8 bases are commonly 8.x
      zh: 需通过 ssh -V 实测；部分 1070e 基线为 OpenSSH 8.x
  - target: Tongsuo 8.5 / Go 1.27
    version: Standalone
    status: default
    note:
      en: Zero-dependency static binaries run across x86_64/ARM64/LoongArch64
      zh: 零依赖静态二进制支持海光/鲲鹏/飞腾/龙芯
---

## PQC readiness assessment

:::claim{level=official source=src-uos-server-20}
UnionTech UOS Server 20 (1070e series) spans multiple upstream bases (Euler/RPM and Debian-derived editions) across x86_64, ARM64, and LoongArch64. Stock OpenSSL 1.1.1/3.0 libraries do not include native NIST FIPS 203 ML-KEM; UpdateTLS guards against unsafe ML-KEM directive injection and supports offline MiPing technical self-checks via `updatetls probe --policy gmt-tlcp`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Not default in stock UOS Server 20 (use Tongsuo 8.5+ / Go 1.27 static)` |
| Default enabled | `Not supported in stock UOS Server 20 OpenSSL 1.1.1/3.0` |
| ML-KEM (TLS 1.3) | Unsupported in stock OpenSSL 1.1.1/3.0 (use Go 1.27 / Envoy / Traefik) |
| ML-DSA signatures | Via Tongsuo 8.5+ / Go 1.27 |
| X.509 / Certificates | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Because UOS Server 20 ships different package baselines across `1060e`/`1070e` lines, always verify actual mapped libraries and `/proc/crypto` on each host rather than relying on OS name alone.

## Upgrade & migration path

Use [[tongsuo]] 8.5+ for GB/T 38636 TLCP 1.1 / RFC 8998 compliance, run static [[go-1-27]] / [[traefik]] / [[envoy]] gateways for international ML-KEM, and align cross-fleet baselines with [[openeuler-24-03-lts]] and [[kylin-v10-sp3]].
