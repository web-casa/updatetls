---
id: rustls
kind: library
status: published
topic: libraries
title: Rustls
description: Memory-safe TLS implementation in Rust enabling X25519MLKEM768 by default since 0.23.27 when paired with `aws-lc-rs`.
summary: Memory-safe TLS implementation in Rust enabling X25519MLKEM768 by default since 0.23.27 when paired with `aws-lc-rs`.
evidence: official
aliases:
  - rustls
lastReviewed: 2026-12-03
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: aws-lc
sources:
  - src-rustls
gotcha: Disabling default features and selecting `ring` silently removes ML-KEM support with zero compiler warning.
upgradePath: Audit Cargo.lock for `rustls >= 0.23.27` + `aws-lc-rs` and verify live endpoint negotiation.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: 0.23.22
defaultEnabledVersion: 0.23.27 (with aws-lc-rs)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: Via provider
  x509MlDsa: Experimental
  mtcSupport: Not yet verified
verifyCommand: cargo tree -p rustls
versionCommand: cargo tree -p rustls
identifiers:
  purl: pkg:cargo/rustls
distroRows:
  - target: rustls + aws-lc-rs
    version: 0.23.27+
    status: default
    note:
      en: X25519MLKEM768 preferred
      zh: 默认优先 X25519MLKEM768
  - target: rustls + ring
    version: 0.17.x
    status: unsupported
    note:
      en: Classical curves only
      zh: 仅古典曲线
versionRanges:
  productFamily: rustls
  scheme: semver
  packages: []
  aliases:
    - rustls
  rules:
    - id: rustls-02327-default
      min: 0.23.27
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Default Enabled (rustls 0.23.27+ with aws-lc-rs Provider)
    - id: rustls-02322-capable
      min: 0.23.22
      maxExclusive: 0.23.27
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (rustls 0.23.22–0.23.26 Opt-in X25519MLKEM768 via aws-lc-rs)
    - id: rustls-below-02322
      maxExclusive: 0.23.22
      state: unsupported
      evidenceState: classical_only
      algorithms: []
      label: Classical Only (rustls < 0.23.22)
---

## PQC readiness assessment

:::claim{level=official source=src-rustls}
Memory-safe TLS implementation in Rust enabling X25519MLKEM768 by default since 0.23.27 when paired with `aws-lc-rs`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `0.23.22` |
| Default enabled | `0.23.27 (with aws-lc-rs)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | Via provider |
| X.509 / Certificates | Experimental |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Disabling default features and selecting `ring` silently removes ML-KEM support with zero compiler warning.

## Upgrade & migration path

Audit Cargo.lock for `rustls >= 0.23.27` + `aws-lc-rs` and verify live endpoint negotiation.

## Verification command

```bash
cargo tree -p rustls
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| rustls + aws-lc-rs | `0.23.27+` | default | X25519MLKEM768 preferred |
| rustls + ring | `0.17.x` | unsupported | Classical curves only |

## Related entries

- [[aws-lc]] (prerequisite)
