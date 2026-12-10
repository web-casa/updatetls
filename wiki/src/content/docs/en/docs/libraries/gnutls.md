---
id: gnutls
kind: library
status: published
topic: libraries
title: GnuTLS
description: LGPL TLS library widely used by Linux system tools, OpenConnect, Samba, and Debian/Fedora mail & messaging components.
summary: LGPL TLS library widely used by Linux system tools, OpenConnect, Samba, and Debian/Fedora mail & messaging components.
evidence: official
aliases:
  - gnutls
  - libgnutls
  - libgnutls30
  - libgnutls30t64
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-gnutls
gotcha: Priority strings (e.g. `NORMAL:-VERS-ALL:+VERS-TLS1.3`) and RHEL/Fedora `crypto-policies` override GnuTLS default group order.
upgradePath: Upgrade to GnuTLS 3.8.10+ (Debian 13 / Fedora 44 / RHEL 10) and audit priority strings.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 3.8.9+ (ML-KEM hybrid groups)
defaultEnabledVersion: 3.8.10+ (policy-dependent)
capabilities:
  mlKemTls: 3.8.9+ (X25519MLKEM768)
  mlDsaSig: 3.8.10+ (ML-DSA)
  x509MlDsa: In progress
  mtcSupport: Unsupported
verifyCommand: gnutls-cli --list | grep -iE "MLKEM|HYBRID"
versionCommand: gnutls-cli --version
identifiers:
  cpe: cpe:2.3:a:gnu:gnutls:-
  repology: gnutls
  packages:
    - gnutls
    - libgnutls30
    - libgnutls30t64
distroRows:
  - target: Debian 13 / Fedora 44
    version: 3.8.9+
    status: capable
    note:
      en: Hybrid ML-KEM supported via Nettle/liboqs
      zh: 支持混合 ML-KEM 密钥交换
  - target: Debian 12 / Ubuntu 24.04
    version: 3.7.x / 3.8.3
    status: unsupported
    note:
      en: No FIPS 203 ML-KEM
      zh: 无 FIPS 203 ML-KEM
versionRanges:
  productFamily: gnutls
  scheme: semver
  packages:
    - gnutls
    - libgnutls30
    - libgnutls30t64
  aliases:
    - gnutls
    - libgnutls
  rules:
    - id: gnutls-389-mlkem
      min: 3.8.9
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
        - ML-KEM-1024
        - ML-DSA
      label: Capable (GnuTLS 3.8.9+ ML-KEM & ML-DSA)
    - id: gnutls-below-389
      maxExclusive: 3.8.9
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Upstream < 3.8.9 (No Native FIPS 203 ML-KEM)
---

## PQC readiness assessment

:::claim{level=official source=src-gnutls}
LGPL TLS library widely used by Linux system tools, OpenConnect, Samba, and Debian/Fedora mail & messaging components.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.8.9+ (ML-KEM hybrid groups)` |
| Default enabled | `3.8.10+ (policy-dependent)` |
| ML-KEM (TLS 1.3) | 3.8.9+ (X25519MLKEM768) |
| ML-DSA signatures | 3.8.10+ (ML-DSA) |
| X.509 / Certificates | In progress |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Priority strings (e.g. `NORMAL:-VERS-ALL:+VERS-TLS1.3`) and RHEL/Fedora `crypto-policies` override GnuTLS default group order.

## Upgrade & migration path

Upgrade to GnuTLS 3.8.10+ (Debian 13 / Fedora 44 / RHEL 10) and audit priority strings.

## Verification command

```bash
gnutls-cli --list | grep -iE "MLKEM|HYBRID"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Fedora 44 | `3.8.9+` | capable | Hybrid ML-KEM supported via Nettle/liboqs |
| Debian 12 / Ubuntu 24.04 | `3.7.x / 3.8.3` | unsupported | No FIPS 203 ML-KEM |
