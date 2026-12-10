---
id: openssl-4-1
kind: library
status: published
topic: libraries
title: OpenSSL 4.0 / 4.1 (DTLS 1.3 & SM2-MLKEM)
description: OpenSSL 4.0 (2026-04-14) added native TLS 1.3 hybrid SM2+ML-KEM (curveSM2MLKEM768), and OpenSSL 4.1 (2026-10-23, latest 4.1.1) added DTLS 1.3 ML-KEM hybrid key exchange. Ships ABI-
summary: OpenSSL 4.0 (2026-04-14) added native TLS 1.3 hybrid SM2+ML-KEM (curveSM2MLKEM768), and OpenSSL 4.1 (2026-10-23, latest 4.1.1) added DTLS 1.3 ML-KEM hybrid key exchange. Ships ABI-breaking libcrypto.so.4.
evidence: live_tested
aliases:
  - openssl-4-1
  - openssl
  - openssl-libs
  - libssl4
  - libcrypto4
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: supersedes
    target: openssl-3-5
sources:
  - src-openssl-4-1
gotcha: During rolling upgrades, some daemons may remain linked to compatibility `libcrypto.so.3` while others load `libcrypto.so.4`. Inspect `/proc/<pid>/maps` via `updatetls probe`.
upgradePath: Verify daemon linkage (`ldd` / `updatetls probe`) and confirm live handshake groups after upgrading.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 4.0.0 (curveSM2MLKEM768) / 4.1.0 (DTLS 1.3 ML-KEM)
defaultEnabledVersion: 4.0.0+ (latest 4.1.1 released 2026-12-01)
capabilities:
  mlKemTls: Default TLS 1.3 + DTLS 1.3 (4.1.0+) + curveSM2MLKEM768 (4.0.0+)
  mlDsaSig: Default Provider
  x509MlDsa: Default Provider
  mtcSupport: Upstream tracking
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: openssl version
identifiers:
  cpe: cpe:2.3:a:openssl:openssl:4.1
  repology: openssl
  packages:
    - openssl
    - openssl-libs
    - libssl4
    - libcrypto4
distroRows:
  - target: Arch Linux (OVH-PVE)
    version: 4.1.1
    status: default
    note:
      en: Verified libcrypto.so.4 mapping & ML-KEM
      zh: 已实测 libcrypto.so.4 映射与 ML-KEM
generatorPreset:
  os: arch-linux
  service: nginx
versionRanges:
  productFamily: openssl
  delegatesTo: openssl-3-5
---

## PQC readiness assessment

:::claim{level=live_tested source=src-openssl-4-1}
OpenSSL 4.0 (2026-04-14) added native TLS 1.3 hybrid SM2+ML-KEM (curveSM2MLKEM768), and OpenSSL 4.1 (2026-10-23, latest 4.1.1) added DTLS 1.3 ML-KEM hybrid key exchange. Ships ABI-breaking libcrypto.so.4.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `4.0.0 (curveSM2MLKEM768) / 4.1.0 (DTLS 1.3 ML-KEM)` |
| Default enabled | `4.0.0+ (latest 4.1.1 released 2026-12-01)` |
| ML-KEM (TLS 1.3) | Default TLS 1.3 + DTLS 1.3 (4.1.0+) + curveSM2MLKEM768 (4.0.0+) |
| ML-DSA signatures | Default Provider |
| X.509 / Certificates | Default Provider |
| Merkle Tree Certs (MTC) | Upstream tracking |

## Key caveats & gotchas

During rolling upgrades, some daemons may remain linked to compatibility `libcrypto.so.3` while others load `libcrypto.so.4`. Inspect `/proc/<pid>/maps` via `updatetls probe`.

## Upgrade & migration path

Verify daemon linkage (`ldd` / `updatetls probe`) and confirm live handshake groups after upgrading.

## Verification command

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Arch Linux (OVH-PVE) | `4.1.1` | default | Verified libcrypto.so.4 mapping & ML-KEM |

## Related entries

- [[openssl-3-5]] (supersedes)
