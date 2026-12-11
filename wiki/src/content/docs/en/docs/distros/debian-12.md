---
id: debian-12
kind: distro
status: published
topic: distros
title: Debian 12 (Bookworm)
description: Stock Bookworm ships OpenSSL 3.0.15 and OpenSSH 9.2 (pre-NIST sntrup761 only). System-linked Nginx and PostgreSQL cannot negotiate X25519MLKEM768.
summary: Stock Bookworm ships OpenSSL 3.0.15 and OpenSSH 9.2 (pre-NIST sntrup761 only). System-linked Nginx and PostgreSQL cannot negotiate X25519MLKEM768.
evidence: live_tested
aliases:
  - debian-12
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
sources:
  - src-debian-12
gotcha: Adding `ssl_ecdh_curve X25519MLKEM768;` to stock Nginx fails `nginx -t` immediately. You also cannot use host `openssl s_client` to probe PQC containers on this machine — use our static Go 1.27 CLI instead.
upgradePath: Upgrade to Debian 13 (Trixie), or front HTTPS traffic with a static Go 1.24+/1.27 binary such as Caddy 2.10+.
pqcStatus: partial
verificationTier: live_tested_ovh_pve
runtimeTestRequired: false
minPqcVersion: N/A (Stock OpenSSL 3.0.15)
defaultEnabledVersion: Not in stock repo
capabilities:
  mlKemTls: Unsupported in stock
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target 127.0.0.1:443 --sni example.com
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:debian:debian_linux:12
  repology: debian_12
dimensions:
  systemOpenSSL: unsupported
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: OpenSSH 9.2 sntrup761 active; static Go 1.24+/Caddy works without OS OpenSSL
distroRows:
  - target: OpenSSL
    version: 3.0.15
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM
      zh: 无原生 FIPS 203 ML-KEM
  - target: OpenSSH
    version: 9.2p1
    status: partial
    note:
      en: sntrup761 only, no ML-KEM-768
      zh: 仅支持 sntrup761，无 ML-KEM-768
  - target: Go 1.27 Static Binaries
    version: Independent
    status: default
    note:
      en: Runs cleanly (glibc 2.36 / kernel 6.1)
      zh: 独立于系统 OpenSSL 直接协商 PQC
generatorPreset:
  os: debian-12
  service: caddy
---

## PQC readiness assessment

:::claim{level=live_tested source=src-debian-12}
Stock Bookworm ships OpenSSL 3.0.15 and OpenSSH 9.2 (pre-NIST sntrup761 only). System-linked Nginx and PostgreSQL cannot negotiate X25519MLKEM768.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (Stock OpenSSL 3.0.15)` |
| Default enabled | `Not in stock repo` |
| ML-KEM (TLS 1.3) | Unsupported in stock |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Adding `ssl_ecdh_curve X25519MLKEM768;` to stock Nginx fails `nginx -t` immediately. You also cannot use host `openssl s_client` to probe PQC containers on this machine — use our static Go 1.27 CLI instead.

## Upgrade & migration path

Upgrade to Debian 13 (Trixie), statically compile Nginx with OpenSSL 3.5+ (`--with-openssl`, see [[legacy-os-custom-openssl]]), or front HTTPS traffic with a static Go 1.24+/1.27 binary such as Caddy 2.10+.

## Verification command

```bash
updatetls probe --target 127.0.0.1:443 --sni example.com
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.0.15` | unsupported | No native FIPS 203 ML-KEM |
| OpenSSH | `9.2p1` | partial | sntrup761 only, no ML-KEM-768 |
| Go 1.27 Static Binaries | `Independent` | default | Runs cleanly (glibc 2.36 / kernel 6.1) |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[legacy-os-custom-openssl]] (related)
