---
id: openanolis-8
kind: distro
status: published
topic: distros
title: OpenAnolis Anolis OS 8
description: "EL8-compatible OpenAnolis LTS (OpenSSL 1.1.1k & OpenSSH 8.0p1 baseline): no native ML-KEM or sntrup761 in stock RPMs; deploy Tongsuo 8.5+ or Go 1.27/Rustls static gateways, or migrate to Anolis OS 23."
summary: "EL8-compatible OpenAnolis LTS (OpenSSL 1.1.1k & OpenSSH 8.0p1 baseline): no native ML-KEM or sntrup761 in stock RPMs; deploy Tongsuo 8.5+ or Go 1.27/Rustls static gateways, or migrate to Anolis OS 23."
evidence: official
aliases:
  - openanolis-8
  - anolis-8
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openanolis-23
  - type: related
    target: tongsuo
  - type: related
    target: rocky-linux-8
sources:
  - src-openanolis-8
gotcha: "Anolis OS 8 ships OpenSSL 1.1.1k and OpenSSH 8.0p1 (classical only). Never inject ML-KEM groups into stock Nginx/Apache/HAProxy/sshd configs; doing so breaks service startup."
upgradePath: "Keep system OpenSSL 1.1.1k untouched; deploy isolated Tongsuo 8.5+ gateways for GM/T TLCP 1.1 or standalone Go 1.27/Caddy/Traefik/Envoy binaries for international ML-KEM, and plan migration to Anolis OS 23."
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Not supported in stock OpenSSL 1.1.1k / OpenSSH 8.0p1 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock EL8 RPMs
capabilities:
  mlKemTls: Unsupported in stock OpenSSL 1.1.1k (use Go 1.27 / Envoy / Traefik)
  mlDsaSig: Unsupported in stock OpenSSL 1.1.1k
  x509MlDsa: Unsupported in stock OpenSSL 1.1.1k
  mtcSupport: Unsupported
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --out ./anolis8-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:openanolis:anolis_os:8
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: EL8-compatible OpenSSL 1.1.1k & OpenSSH 8.0p1; classical-only stock stack (zero-OS-upgrade PQC via static Go/Rustls/Envoy or Tongsuo 8.5+)
distroRows:
  - target: OpenSSL (stock RPM)
    version: 1.1.1k
    status: unsupported
    note:
      en: Legacy OpenSSL 1.1.1k; no native ML-KEM
      zh: 经典 OpenSSL 1.1.1k；无原生 ML-KEM
  - target: OpenSSH
    version: 8.0p1
    status: unsupported
    note:
      en: Pre-9.0 OpenSSH; lacks both mlkem768 and sntrup761
      zh: 低于 9.0 版本，无 mlkem768 与 sntrup761
  - target: Static Go 1.27 / Tongsuo 8.5
    version: Standalone
    status: default
    note:
      en: Pure-Go static binaries run air-gapped on Anolis 8 without glibc upgrades
      zh: 纯 Go 静态二进制与独立 Tongsuo 8.5 无需升级系统 glibc 即可运行
---

## PQC readiness assessment

:::claim{level=official source=src-openanolis-8}
OpenAnolis Anolis OS 8 is binary-compatible with EL8 and ships OpenSSL 1.1.1k plus OpenSSH 8.0p1. Neither system OpenSSL nor system OpenSSH supports post-quantum key exchange, so UpdateTLS blocks ML-KEM directives on stock system services to prevent startup failures.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Not supported in stock OpenSSL 1.1.1k / OpenSSH 8.0p1` |
| Default enabled | `Not supported in stock EL8 RPMs` |
| ML-KEM (TLS 1.3) | Unsupported in stock OpenSSL 1.1.1k (use Go 1.27 / Envoy / Traefik) |
| ML-DSA signatures | Unsupported in stock OpenSSL 1.1.1k |
| X.509 / Certificates | Unsupported in stock OpenSSL 1.1.1k |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Never force `X25519MLKEM768` or `mlkem768x25519-sha256` into Anolis OS 8 stock Nginx, Apache, HAProxy, or OpenSSH configs.

## Upgrade & migration path

Use standalone [[tongsuo]] 8.5+ for GM/T compliance or [[go-1-27]] / [[caddy]] / [[traefik]] for international ML-KEM, and plan OS upgrades toward [[openanolis-23]] (analogous to [[rocky-linux-8]] lifecycle planning).
