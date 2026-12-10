---
id: arch-linux
kind: distro
status: published
topic: distros
title: Arch Linux (Rolling)
description: "Live-tested on OVH-PVE: Arch Linux rolling already ships OpenSSL 4.1.1 (`libcrypto.so.4`), OpenSSH 10.6p2 (`mlkem768x25519-sha256` default), and PostgreSQL 18.7 (`/var/lib/postgres"
summary: "Live-tested on OVH-PVE: Arch Linux rolling already ships OpenSSL 4.1.1 (`libcrypto.so.4`), OpenSSH 10.6p2 (`mlkem768x25519-sha256` default), and PostgreSQL 18.7 (`/var/lib/postgres/data`)."
evidence: live_tested
aliases:
  - arch-linux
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
  - src-arch-linux
gotcha: OpenSSL 4.x bumps the SONAME to `libcrypto.so.4` / `libssl.so.4` (legacy packages may still link `libcrypto.so.3` simultaneously), and Arch PostgreSQL 18.7 still defaults `ssl_groups` to classical `X25519:prime256v1` until configured.
upgradePath: Check mixed `.so.3`/`.so.4` daemon linkages and explicitly enable `ssl_groups = X25519MLKEM768:X25519` in `/var/lib/postgres/data/postgresql.conf`.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Rolling (2025-04+)
defaultEnabledVersion: Rolling (OpenSSL 4.1.1 + OpenSSH 10.6p2 + PostgreSQL 18.7)
capabilities:
  mlKemTls: Default (OpenSSL 4.1.1)
  mlDsaSig: OpenSSL 4.1.1
  x509MlDsa: OpenSSL 4.1.1
  mtcSupport: Tracking upstream
verifyCommand: openssl version && updatetls probe --target "ssh://127.0.0.1:22" --target "postgres://127.0.0.1:5432?mode=auto"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:archlinux:arch_linux:-
  repology: arch
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Rolling OpenSSL 3.5+/4.x + OpenSSH 10.x
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 4.1.1 (libcrypto.so.4)
    status: default
    note:
      en: Latest OpenSSL 4 SONAME verified
      zh: 已实测兼容 OpenSSL 4.1.1 SONAME
  - target: OpenSSH (OVH-PVE)
    version: 10.6p2
    status: default
    note:
      en: Live KEXINIT advertises mlkem768x25519-sha256
      zh: 实时广播 mlkem768x25519-sha256
  - target: PostgreSQL (OVH-PVE)
    version: 18.7 (/var/lib/postgres/data)
    status: capable
    note:
      en: Auto-discovered by UpdateTLS v2.0.3+; configure ssl_groups
      zh: UpdateTLS v2.0.3+ 自动发现，需配置 ssl_groups
generatorPreset:
  os: arch-linux
  service: postgresql
---

## PQC readiness assessment

:::claim{level=live_tested source=src-arch-linux}
Live-tested on OVH-PVE: Arch Linux rolling already ships OpenSSL 4.1.1 (`libcrypto.so.4`), OpenSSH 10.6p2 (`mlkem768x25519-sha256` default), and PostgreSQL 18.7 (`/var/lib/postgres/data`).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Rolling (2025-04+)` |
| Default enabled | `Rolling (OpenSSL 4.1.1 + OpenSSH 10.6p2 + PostgreSQL 18.7)` |
| ML-KEM (TLS 1.3) | Default (OpenSSL 4.1.1) |
| ML-DSA signatures | OpenSSL 4.1.1 |
| X.509 / Certificates | OpenSSL 4.1.1 |
| Merkle Tree Certs (MTC) | Tracking upstream |

## Key caveats & gotchas

OpenSSL 4.x bumps the SONAME to `libcrypto.so.4` / `libssl.so.4` (legacy packages may still link `libcrypto.so.3` simultaneously), and Arch PostgreSQL 18.7 still defaults `ssl_groups` to classical `X25519:prime256v1` until configured.

## Upgrade & migration path

Check mixed `.so.3`/`.so.4` daemon linkages and explicitly enable `ssl_groups = X25519MLKEM768:X25519` in `/var/lib/postgres/data/postgresql.conf`.

## Verification command

```bash
openssl version && updatetls probe --target "ssh://127.0.0.1:22" --target "postgres://127.0.0.1:5432?mode=auto"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `4.1.1 (libcrypto.so.4)` | default | Latest OpenSSL 4 SONAME verified |
| OpenSSH (OVH-PVE) | `10.6p2` | default | Live KEXINIT advertises mlkem768x25519-sha256 |
| PostgreSQL (OVH-PVE) | `18.7 (/var/lib/postgres/data)` | capable | Auto-discovered by UpdateTLS v2.0.3+; configure ssl_groups |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
