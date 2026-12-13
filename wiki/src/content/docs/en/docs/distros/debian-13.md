---
id: debian-13
kind: distro
status: published
topic: distros
title: Debian 13 (Trixie)
description: Ships OpenSSL 3.5 and OpenSSH 10.0 out of the box, making it the cleanest Debian LTS baseline for post-quantum hybrid TLS and SSH.
summary: Ships OpenSSL 3.5 and OpenSSH 10.0 out of the box, making it the cleanest Debian LTS baseline for post-quantum hybrid TLS and SSH.
evidence: live_tested
aliases:
  - debian-13
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
  - type: related
    target: postgresql
sources:
  - src-debian-13
gotcha: Upgraded Nginx/Apache configs often keep legacy `ssl_ecdh_curve X25519:secp384r1;`, which silently disables OpenSSL 3.5’s default ML-KEM groups. Docker containers running bookworm images remain classical-only.
upgradePath: Audit `/etc/nginx` and `/etc/ssh/sshd_config` for explicit curve/KEX pinning, then verify live listening ports with the UpdateTLS Go 1.27 probe.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: "13.0"
defaultEnabledVersion: 13.0 (OpenSSL 3.5 + OpenSSH 10.0)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: OpenSSL 3.5
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:debian:debian_linux:13
  repology: debian_13
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Native OpenSSL 3.5 LTS + OpenSSH 10.0
distroRows:
  - target: OpenSSL
    version: 3.5.x
    status: default
    note:
      en: Native FIPS 203/204/205 in default provider
      zh: 默认 provider 原生支持 FIPS 203/204/205
  - target: OpenSSH
    version: 10.0p2
    status: default
    note:
      en: mlkem768x25519-sha256 preferred by default
      zh: 默认优先协商 mlkem768x25519-sha256
  - target: Nginx / HAProxy
    version: Linked to 3.5
    status: capable
    note:
      en: Requires TLS 1.3 without classical-only curve pin
      zh: 需开启 TLS 1.3 且不被旧曲线指令锁死
generatorPreset:
  os: debian-13
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-debian-13}
Ships OpenSSL 3.5 and OpenSSH 10.0 out of the box, making it the cleanest Debian LTS baseline for post-quantum hybrid TLS and SSH.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `13.0` |
| Default enabled | `13.0 (OpenSSL 3.5 + OpenSSH 10.0)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | OpenSSL 3.5 |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Upgraded Nginx/Apache configs often keep legacy `ssl_ecdh_curve X25519:secp384r1;`, which silently disables OpenSSL 3.5’s default ML-KEM groups. Docker containers running bookworm images remain classical-only.

## Upgrade & migration path

Audit `/etc/nginx` and `/etc/ssh/sshd_config` for explicit curve/KEX pinning, then verify live listening ports with the UpdateTLS Go 1.27 probe.

## Verification command

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | Native FIPS 203/204/205 in default provider |
| OpenSSH | `10.0p2` | default | mlkem768x25519-sha256 preferred by default |
| Nginx / HAProxy | `Linked to 3.5` | capable | Requires TLS 1.3 without classical-only curve pin |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[postgresql]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13)

Multi-protocol KVM verification on **Debian 13 Trixie (`6.12.121+deb13-cloud-amd64`, `OpenSSL 3.5.10 1 Dec 2026` + `OpenSSH_10.0p2 Debian-7+deb13u4`)**:
- **Nginx positive/negative contrast**: port `443` (`ssl_ecdh_curve X25519MLKEM768:X25519`) negotiated **`X25519MLKEM768`** (`observed_live`), while port `8443` (`ssl_ecdh_curve X25519`) downgraded to classical **`X25519`** (`classical_only`).
- **OpenSSH 10.0p2 (`22`)**: live `SSH_MSG_KEXINIT` advertised **`mlkem768x25519-sha256`** first (`observed_live`).
- **PostgreSQL 17 (`5432`)**: despite linking `OpenSSL 3.5.10`, `SSLRequest` negotiated classical **`secp256r1 (P-256)`** (`classical_only`).
- **Node.js v24.11.1 (`9443`)**: official static binary (bundled `OpenSSL 3.5.4`) negotiated **`X25519MLKEM768`** (`observed_live`) with zero custom curve config.
