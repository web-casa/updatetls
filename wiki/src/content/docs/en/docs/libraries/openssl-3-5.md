---
id: openssl-3-5
kind: library
status: published
topic: libraries
title: OpenSSL 3.5 LTS
description: "Long-Term Support (LTS) branch introducing native FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) in the default provider. Note: OpenSSL 3.6 reached EOL on 2026-11-01;"
summary: "Long-Term Support (LTS) branch introducing native FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) in the default provider. Note: OpenSSL 3.6 reached EOL on 2026-11-01; stay on 3.5 LTS or track 4.0/4.1."
evidence: live_tested
aliases:
  - openssl-3-5
  - openssl
  - libssl
  - libcrypto
  - openssl-libs
  - libssl3
  - libssl3t64
  - libcrypto3
  - openssl35
  - openssl35-libs
  - libssl35
  - openssl-quic
  - openssl-quic-libs
  - libssl-quic
lastReviewed: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: related
    target: debian-13
  - type: related
    target: nginx
  - type: related
    target: postgresql
  - type: related
    target: legacy-os-custom-openssl
sources:
  - src-openssl-3-5
gotcha: "Having OpenSSL 3.5 installed does NOT guarantee services use it: OpenLiteSpeed bundles BoringSSL, Go uses stdlib, and explicit `SSL_CTX_set1_groups_list` overrides defaults."
upgradePath: Verify `ldd` linkage of each daemon and test live TLS handshakes.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: false
minPqcVersion: 3.5.0
defaultEnabledVersion: 3.5.0
capabilities:
  mlKemTls: Default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
  mlDsaSig: ML-DSA-44/65/87 + SLH-DSA
  x509MlDsa: Supported
  mtcSupport: Not yet verified
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: openssl version
identifiers:
  cpe: cpe:2.3:a:openssl:openssl:3.5
  repology: openssl
  packages:
    - openssl
    - openssl-libs
    - libssl3
    - libssl3t64
    - libcrypto3
    - openssl35
    - openssl35-libs
    - libssl35
    - openssl-quic
    - openssl-quic-libs
    - libssl-quic
distroRows:
  - target: Debian 13 / Ubuntu 26.04 / RHEL 10
    version: 3.5.x
    status: default
    note:
      en: Stock default system library
      zh: 官方源默认系统库
  - target: Ubuntu 24.04 / Debian 12
    version: 3.0.x
    status: unsupported
    note:
      en: No native ML-KEM
      zh: 无原生 ML-KEM
versionRanges:
  productFamily: openssl
  scheme: openssl
  packages:
    - openssl
    - openssl-libs
    - libssl3
    - libssl3t64
    - libcrypto3
    - libssl4
    - libcrypto4
    - openssl35
    - openssl35-libs
    - libssl35
    - openssl-quic
    - openssl-quic-libs
    - libssl-quic
  aliases:
    - openssl
    - openssl-3-5
    - openssl-4-1
    - libssl
    - libcrypto
  legacyPackages:
    - libssl1.1
    - libcrypto1.1
  legacyLabel: Legacy OpenSSL 1.1 (Unsupported — No Native ML-KEM)
  rules:
    - id: openssl-41-native
      min: 4.1.0
      state: default_enabled
      evidenceState: capable
      articleSlug: openssl-4-1
      algorithms:
        - X25519MLKEM768
        - SecP256r1MLKEM768
        - SecP384r1MLKEM1024
        - ML-KEM-1024
        - ML-DSA
        - SLH-DSA
      label: Capable (OpenSSL 4.1+ Native ML-KEM & ML-DSA)
    - id: openssl-35-native
      min: 3.5.0
      maxExclusive: 4.1.0
      state: default_enabled
      evidenceState: capable
      articleSlug: openssl-3-5
      algorithms:
        - X25519MLKEM768
        - SecP256r1MLKEM768
        - SecP384r1MLKEM1024
        - ML-KEM-768
        - ML-KEM-1024
        - ML-DSA
        - SLH-DSA
      label: Capable (OpenSSL 3.5+ Native ML-KEM/ML-DSA)
    - id: openssl-el9-possible-backport
      min: 3.2.2
      maxExclusive: 3.5.0
      distroMatch:
        - rhel-9
        - rocky-9
        - rocky-linux-9
        - almalinux-9
        - oracle-linux-9
        - ol-9
      state: possible_backport
      evidenceState: unknown
      algorithms: []
      label: EL9 3.2.x Package (Verify 9.7+ OpenSSL 3.5 Rebase, Backports & Live Handshake)
      note: EL 9.6 ships OpenSSL 3.2.2 without native ML-KEM (RHEL/Oracle Linux 9.7 rebase to OpenSSL 3.5 adds native ML-KEM/ML-DSA, gated by crypto-policies). Treat 3.2.2–3.4.x on EL9 conservatively until verified via live probe.
    - id: openssl-below-35
      maxExclusive: 3.5.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Upstream < 3.5 (No Native ML-KEM; Check Distro Backports)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-openssl-3-5}
Long-Term Support (LTS) branch introducing native FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) in the default provider. Note: OpenSSL 3.6 reached EOL on 2026-11-01; stay on 3.5 LTS or track 4.0/4.1.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.5.0` |
| Default enabled | `3.5.0` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) |
| ML-DSA signatures | ML-DSA-44/65/87 + SLH-DSA |
| X.509 / Certificates | Supported |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Having OpenSSL 3.5 installed does NOT guarantee services use it: OpenLiteSpeed bundles BoringSSL, Go uses stdlib, and explicit `SSL_CTX_set1_groups_list` overrides defaults.

## Upgrade & migration path

Verify `ldd` linkage of each daemon and test live TLS handshakes.

## Verification command

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / RHEL 10 | `3.5.x` | default | Stock default system library |
| Ubuntu 24.04 / Debian 12 | `3.0.x` | unsupported | No native ML-KEM |

## Related entries

- [[debian-13]] (related)
- [[nginx]] (related)
- [[postgresql]] (related)
