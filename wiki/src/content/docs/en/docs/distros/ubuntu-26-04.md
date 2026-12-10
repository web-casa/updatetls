---
id: ubuntu-26-04
kind: distro
status: published
topic: distros
title: Ubuntu 26.04 LTS
description: Modern Ubuntu LTS with native OpenSSL 3.5 and OpenSSH 10.2 enabling hybrid ML-KEM key exchange across the default system stack.
summary: Modern Ubuntu LTS with native OpenSSL 3.5 and OpenSSH 10.2 enabling hybrid ML-KEM key exchange across the default system stack.
evidence: live_tested
aliases:
  - ubuntu-26-04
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
  - type: related
    target: postgresql
sources:
  - src-ubuntu-26-04
gotcha: In-place `do-release-upgrade` preserves old `/etc/nginx` and `/etc/ssh/sshd_config` files that may still pin classical-only curves.
upgradePath: Run `updatetls probe` right after upgrading to verify live listening endpoints negotiate X25519MLKEM768.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: "26.04"
defaultEnabledVersion: 26.04 (OpenSSL 3.5 + OpenSSH 10.2)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: OpenSSL 3.5
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: openssl version && ssh -Q kex | grep mlkem
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:canonical:ubuntu_linux:26.04
  repology: ubuntu_26_04
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Native OpenSSL 3.5 LTS + OpenSSH 10.x
distroRows:
  - target: OpenSSL
    version: 3.5.x
    status: default
    note:
      en: FIPS 203/204/205 native
      zh: 原生支持 FIPS 203/204/205
  - target: OpenSSH
    version: 10.2p1
    status: default
    note:
      en: mlkem768x25519-sha256 default
      zh: 默认优先 mlkem768x25519-sha256
generatorPreset:
  os: ubuntu-2604
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-ubuntu-26-04}
Modern Ubuntu LTS with native OpenSSL 3.5 and OpenSSH 10.2 enabling hybrid ML-KEM key exchange across the default system stack.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `26.04` |
| Default enabled | `26.04 (OpenSSL 3.5 + OpenSSH 10.2)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | OpenSSL 3.5 |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

In-place `do-release-upgrade` preserves old `/etc/nginx` and `/etc/ssh/sshd_config` files that may still pin classical-only curves.

## Upgrade & migration path

Run `updatetls probe` right after upgrading to verify live listening endpoints negotiate X25519MLKEM768.

## Verification command

```bash
openssl version && ssh -Q kex | grep mlkem
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | FIPS 203/204/205 native |
| OpenSSH | `10.2p1` | default | mlkem768x25519-sha256 default |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[postgresql]] (related)
