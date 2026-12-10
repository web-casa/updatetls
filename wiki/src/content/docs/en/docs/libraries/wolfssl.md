---
id: wolfssl
kind: library
status: published
topic: libraries
title: wolfSSL
description: Embedded & IoT TLS library supporting native FIPS 203 ML-KEM and FIPS 204 ML-DSA without external liboqs when compiled with PQC build flags.
summary: Embedded & IoT TLS library supporting native FIPS 203 ML-KEM and FIPS 204 ML-DSA without external liboqs when compiled with PQC build flags.
evidence: official
aliases:
  - wolfssl
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-wolfssl
gotcha: Distro/firmware builds often omit `--enable-mlkem` to save flash space on OpenWrt/IoT targets; version alone does not prove PQC is compiled in.
upgradePath: Rebuild with `--enable-mlkem --enable-dilithium` (or wolfSSL 5.8+ native flags) and verify live handshake.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 5.7.2+ (Native ML-KEM / ML-DSA)
defaultEnabledVersion: Opt-in compile flags (--enable-mlkem)
capabilities:
  mlKemTls: Compile-time opt-in
  mlDsaSig: Compile-time opt-in
  x509MlDsa: Supported with flags
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com"
versionCommand: wolfssl-config --version
identifiers:
  cpe: cpe:2.3:a:wolfssl:wolfssl:-
  repology: wolfssl
  packages:
    - wolfssl
distroRows:
  - target: Embedded / OpenWrt
    version: 5.7.2+ (custom build)
    status: capable
    note:
      en: Requires PQC compile flags
      zh: 需开启 PQC 编译参数
versionRanges:
  productFamily: wolfssl
  scheme: semver
  packages:
    - wolfssl
    - libwolfssl
  aliases:
    - wolfssl
  rules:
    - id: wolfssl-576-mlkem
      min: 5.7.6
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
        - ML-KEM-1024
        - ML-DSA
      label: Capable (wolfSSL 5.7.6+ ML-KEM & ML-DSA; Build-Flag Dependent)
    - id: wolfssl-below-576
      maxExclusive: 5.7.6
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Upstream < 5.7.6 (No Final FIPS 203 ML-KEM)
---

## PQC readiness assessment

:::claim{level=official source=src-wolfssl}
Embedded & IoT TLS library supporting native FIPS 203 ML-KEM and FIPS 204 ML-DSA without external liboqs when compiled with PQC build flags.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `5.7.2+ (Native ML-KEM / ML-DSA)` |
| Default enabled | `Opt-in compile flags (--enable-mlkem)` |
| ML-KEM (TLS 1.3) | Compile-time opt-in |
| ML-DSA signatures | Compile-time opt-in |
| X.509 / Certificates | Supported with flags |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Distro/firmware builds often omit `--enable-mlkem` to save flash space on OpenWrt/IoT targets; version alone does not prove PQC is compiled in.

## Upgrade & migration path

Rebuild with `--enable-mlkem --enable-dilithium` (or wolfSSL 5.8+ native flags) and verify live handshake.

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Embedded / OpenWrt | `5.7.2+ (custom build)` | capable | Requires PQC compile flags |
