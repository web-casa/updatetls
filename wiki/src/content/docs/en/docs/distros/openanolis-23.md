---
id: openanolis-23
kind: distro
status: published
topic: distros
title: OpenAnolis Anolis OS 23
description: "Next-generation OpenAnolis server release (Linux 6.6, OpenSSL 3.0.x baseline): strong Tongsuo/Babassl & GM/T commercial crypto ecosystem, with international PQC via Go 1.24+/Rustls/Tongsuo 8.5+ until native OpenSSL 3.5+ lands."
summary: "Next-generation OpenAnolis server release (Linux 6.6, OpenSSL 3.0.x baseline): strong Tongsuo/Babassl & GM/T commercial crypto ecosystem, with international PQC via Go 1.24+/Rustls/Tongsuo 8.5+ until native OpenSSL 3.5+ lands."
evidence: official
aliases:
  - openanolis-23
  - anolis-23
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openanolis-8
  - type: related
    target: tongsuo
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: openssl-3-5
sources:
  - src-openanolis-23
gotcha: "Anolis OS 23 ships OpenSSL 3.0.x by default (no native FIPS 203 ML-KEM in stock OpenSSL), while offering tight Tongsuo integration for GM/T TLCP 1.1 / RFC 8998. Always separate GM/T compliance from post-quantum readiness."
upgradePath: "Use Tongsuo 8.5+ for GM/T (TLCP 1.1 / RFC 8998) and experimental SM2+ML-KEM tracks; deploy Caddy, Traefik v3.6+, Envoy v1.36+, or Go 1.27 static binaries for zero-OS-upgrade international ML-KEM."
pqcStatus: partial
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Via Tongsuo 8.5+ / Go 1.24+ / Rustls (stock OpenSSL 3.0.x lacks native ML-KEM)
defaultEnabledVersion: Not default in stock OpenSSL 3.0.x
capabilities:
  mlKemTls: Via Tongsuo 8.5+ / Go 1.24+ / Rustls
  mlDsaSig: Via Tongsuo 8.5+ / Go 1.27
  x509MlDsa: Via Tongsuo 8.5+ / Go 1.27
  mtcSupport: Not yet verified
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./anolis23-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:openanolis:anolis_os:23
dimensions:
  systemOpenSSL: unsupported
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: Stock OpenSSL 3.0.x; native OpenSSL 3.5+ ML-KEM not confirmed in default RPM repos (verify live host with updatetls probe)
distroRows:
  - target: OpenSSL (stock RPM)
    version: 3.0.x
    status: unsupported
    note:
      en: Stock OpenSSL 3.0.x lacks native FIPS 203 ML-KEM
      zh: 默认 OpenSSL 3.0.x 无原生 FIPS 203 ML-KEM
  - target: OpenSSH
    version: 9.x
    status: partial
    note:
      en: Interim sntrup761 KEX; verify live KEXINIT
      zh: 过渡态 sntrup761 KEX；需实测 KEXINIT
  - target: Tongsuo 8.5 / Go 1.27
    version: Opt-in / Static
    status: default
    note:
      en: GM/T TLCP 1.1 & RFC 8998 via Tongsuo; FIPS ML-KEM via Go 1.27 / Envoy / Traefik
      zh: Tongsuo 承担国密 TLCP/RFC 8998；Go 1.27 / Envoy / Traefik 承担国际 ML-KEM
---

## PQC readiness assessment

:::claim{level=official source=src-openanolis-23}
OpenAnolis Anolis OS 23 ships a modern Linux 6.6 kernel (with kernel SM3/SM4 module availability depending on kernel config) and OpenSSL 3.0.x baseline across x86_64, ARM64 (Kunpeng/Phytium), and LoongArch64. Native FIPS 203 ML-KEM is not enabled in stock OpenSSL 3.0.x, so international PQC should be delivered via standalone Go 1.24+/Rustls/BoringSSL edges while GM/T commercial crypto runs via Tongsuo 8.5+.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Via Tongsuo 8.5+ / Go 1.24+ / Rustls` |
| Default enabled | `Not default in stock OpenSSL 3.0.x` |
| ML-KEM (TLS 1.3) | Via Tongsuo 8.5+ / Go 1.24+ / Rustls |
| ML-DSA signatures | Via Tongsuo 8.5+ / Go 1.27 |
| X.509 / Certificates | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Verify both kernel `/proc/crypto` SM3/SM4 drivers and actual linked process libraries (`updatetls probe --policy gmt-tlcp`) rather than assuming GM/T or PQC compliance from OS branding alone.

## Upgrade & migration path

Use [[tongsuo]] 8.5.0+ for GB/T 38636 TLCP 1.1 / RFC 8998 workloads, keep [[go-1-27]] or [[envoy]] / [[traefik]] on international edges for FIPS 203 ML-KEM, and track [[openanolis-8]] migrations onto Anolis OS 23.
