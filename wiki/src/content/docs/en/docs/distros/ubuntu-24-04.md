---
id: ubuntu-24-04
kind: distro
status: published
topic: distros
title: Ubuntu 24.04 LTS (Noble)
description: Currently the most common cloud VPS OS, but stock OpenSSL 3.0.13 predates FIPS 203 ML-KEM. Stock Nginx and Apache cannot negotiate X25519MLKEM768.
summary: Currently the most common cloud VPS OS, but stock OpenSSL 3.0.13 predates FIPS 203 ML-KEM. Stock Nginx and Apache cannot negotiate X25519MLKEM768.
evidence: live_tested
aliases:
  - ubuntu-24-04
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
sources:
  - src-ubuntu-24-04
gotcha: Copying `ssl_ecdh_curve X25519MLKEM768;` from online blogs onto Ubuntu 24.04 causes `nginx -t` to fail immediately.
upgradePath: Upgrade to Ubuntu 26.04 LTS when ready, or deploy Caddy 2.10+ (Go 1.24+ static binary) in front of local apps without replacing OS OpenSSL.
pqcStatus: partial
verificationTier: live_tested_ovh_pve
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 3.0.13)
defaultEnabledVersion: Not in stock repo
capabilities:
  mlKemTls: Unsupported in stock
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: openssl version && updatetls probe --target 127.0.0.1:443
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:canonical:ubuntu_linux:24.04
  repology: ubuntu_24_04
dimensions:
  systemOpenSSL: unsupported
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: OpenSSH 9.6 sntrup761 active by default; stock OpenSSL 3.0.13 lacks native ML-KEM
distroRows:
  - target: OpenSSL
    version: 3.0.13
    status: unsupported
    note:
      en: No native ML-KEM
      zh: 无原生 ML-KEM
  - target: OpenSSH
    version: 9.6p1
    status: partial
    note:
      en: sntrup761 only, not NIST ML-KEM
      zh: 仅 sntrup761，非 NIST ML-KEM
  - target: Caddy (Official Repo)
    version: 2.10+ (Go 1.24+)
    status: default
    note:
      en: Works independently of OpenSSL 3.0
      zh: 不依赖系统 OpenSSL 3.0，开箱支持
generatorPreset:
  os: ubuntu-2404
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-ubuntu-24-04}
Currently the most common cloud VPS OS, but stock OpenSSL 3.0.13 predates FIPS 203 ML-KEM. Stock Nginx and Apache cannot negotiate X25519MLKEM768.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 3.0.13)` |
| Default enabled | `Not in stock repo` |
| ML-KEM (TLS 1.3) | Unsupported in stock |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Copying `ssl_ecdh_curve X25519MLKEM768;` from online blogs onto Ubuntu 24.04 causes `nginx -t` to fail immediately.

## Upgrade & migration path

Upgrade to Ubuntu 26.04 LTS when ready, compile Nginx/Apache against isolated OpenSSL 3.5+ without modifying system `libssl.so.3` (see [[legacy-os-custom-openssl]]), or deploy Caddy 2.10+ (Go 1.24+ static binary) in front of local apps.

## Verification command

```bash
openssl version && updatetls probe --target 127.0.0.1:443
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.0.13` | unsupported | No native ML-KEM |
| OpenSSH | `9.6p1` | partial | sntrup761 only, not NIST ML-KEM |
| Caddy (Official Repo) | `2.10+ (Go 1.24+)` | default | Works independently of OpenSSL 3.0 |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[legacy-os-custom-openssl]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13, HestiaCP Full Stack)

KVM verification on **Ubuntu 24.04.5 LTS (`6.8.0-155-generic`)** running a full **HestiaCP** control panel stack (Nginx + Apache2 + MariaDB + Exim4 + Dovecot + Bind9):
- **Split posture between panel UI and system-linked daemons**: the bundled `hestia-nginx` admin listener (`8083`) negotiated PQC (`observed_live`), whereas every system OpenSSL 3.0 daemon — `MariaDB (3306)`, `Exim4 (465 / 587 STARTTLS)`, and `Dovecot (993 / 143 STARTTLS)` — negotiated classical **`X25519`** or **`secp256r1 (P-256)`** (`classical_only`).
- Always probe each listening protocol with `updatetls probe --target` on panel-managed Ubuntu 24.04 hosts rather than extrapolating from the admin UI port.
