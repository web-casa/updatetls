---
id: aws-lc
kind: library
status: published
topic: libraries
title: AWS-LC
description: AWS’s general-purpose cryptographic library powering CloudFront, ALB, and Rustls’s default `aws-lc-rs` backend.
summary: AWS’s general-purpose cryptographic library powering CloudFront, ALB, and Rustls’s default `aws-lc-rs` backend.
evidence: official
aliases:
  - aws-lc
  - aws-lc-rs
  - aws-lc-sys
lastReviewed: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-aws-lc
gotcha: Cross-compiling `aws-lc-sys` to `aarch64-unknown-linux-musl` requires careful musl C toolchain setup (`cross` container recommended) and avoiding `opt-level="s/z"` bugs.
upgradePath: Keep `aws-lc-rs` updated and avoid forcing legacy `ring` provider in Rustls.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: 1.38.0
defaultEnabledVersion: 1.46.0+
capabilities:
  mlKemTls: X25519MLKEM768, SecP256r1MLKEM768
  mlDsaSig: ML-DSA-44/65/87
  x509MlDsa: Supported
  mtcSupport: Not yet verified
verifyCommand: cargo tree | grep -E "rustls|aws-lc"
versionCommand: strings <bin> | grep -i aws-lc
identifiers:
  cpe: cpe:2.3:a:amazon:aws-lc:-
  repology: aws-lc
distroRows:
  - target: crates.io (aws-lc-rs)
    version: 1.12+
    status: default
    note:
      en: Default Rustls PQC provider
      zh: Rustls 默认 PQC 提供者
versionRanges:
  productFamily: aws-lc
  scheme: semver
  packages: []
  aliases:
    - aws-lc
    - aws-lc-rs
    - aws-lc-sys
  rules:
    - id: awslc-112-default
      min: 1.12.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
        - ML-KEM-1024
        - ML-DSA
      label: Capable (AWS-LC 1.12+ FIPS 203 ML-KEM & ML-DSA)
    - id: awslc-18-capable
      min: 1.8.0
      maxExclusive: 1.12.0
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
      label: Capable (AWS-LC 1.8–1.11 ML-KEM)
    - id: awslc-below-18
      maxExclusive: 1.8.0
      state: unsupported
      evidenceState: classical_only
      algorithms: []
      label: Classical Only (AWS-LC < 1.8)
---

## PQC readiness assessment

:::claim{level=official source=src-aws-lc}
AWS’s general-purpose cryptographic library powering CloudFront, ALB, and Rustls’s default `aws-lc-rs` backend.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `1.38.0` |
| Default enabled | `1.46.0+` |
| ML-KEM (TLS 1.3) | X25519MLKEM768, SecP256r1MLKEM768 |
| ML-DSA signatures | ML-DSA-44/65/87 |
| X.509 / Certificates | Supported |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Cross-compiling `aws-lc-sys` to `aarch64-unknown-linux-musl` requires careful musl C toolchain setup (`cross` container recommended) and avoiding `opt-level="s/z"` bugs.

## Upgrade & migration path

Keep `aws-lc-rs` updated and avoid forcing legacy `ring` provider in Rustls.

## Verification command

```bash
cargo tree | grep -E "rustls|aws-lc"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| crates.io (aws-lc-rs) | `1.12+` | default | Default Rustls PQC provider |
