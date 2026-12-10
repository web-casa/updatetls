---
id: openhitls
kind: library
status: published
topic: libraries
title: openHiTLS (国产开源密码库)
description: Modular open-source crypto & TLS library backed by Chinese open-source communities (openEuler ecosystem), implementing both GM/T (SM2/SM3/SM4/TLCP) and NIST PQC (ML-KEM, ML-DSA, SL
summary: Modular open-source crypto & TLS library backed by Chinese open-source communities (openEuler ecosystem), implementing both GM/T (SM2/SM3/SM4/TLCP) and NIST PQC (ML-KEM, ML-DSA, SLH-DSA).
evidence: official
aliases:
  - openhitls
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: compares-with
    target: tongsuo
sources:
  - src-openhitls
gotcha: Integration with mainstream Nginx/OpenSSH requires provider/engine integration or application-level linking.
upgradePath: Evaluate openHiTLS on openEuler 25.03+ for unified GM/T + PQC compliance architectures.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 0.3.3 (MulanPSL-2.0)
defaultEnabledVersion: Modular compile-time selection
capabilities:
  mlKemTls: Native ML-KEM + Hybrid
  mlDsaSig: Native ML-DSA & SLH-DSA
  x509MlDsa: Supported
  mtcSupport: Unsupported
verifyCommand: ldconfig -p | grep -i hitls
versionCommand: hitls version
identifiers:
  purl: pkg:github/openHiTLS/openHiTLS
distroRows:
  - target: openEuler Ecosystem
    version: 0.2+
    status: capable
    note:
      en: Unified GM/T + NIST PQC library
      zh: 国密与 NIST PQC 一体化密码库
versionRanges:
  productFamily: openhitls
  scheme: semver
  packages:
    - openhitls
  aliases:
    - openhitls
  rules:
    - id: openhitls-03-pqc
      min: 0.3.0
      state: capable
      evidenceState: capable
      algorithms:
        - ML-KEM-768
        - ML-DSA
        - SLH-DSA
        - TLCP-1.1
      label: Capable (openHiTLS 0.3+ Native ML-KEM, ML-DSA & GM/T)
    - id: openhitls-below-03
      maxExclusive: 0.3.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Early openHiTLS (< 0.3.0)
---

## PQC readiness assessment

:::claim{level=official source=src-openhitls}
Modular open-source crypto & TLS library backed by Chinese open-source communities (openEuler ecosystem), implementing both GM/T (SM2/SM3/SM4/TLCP) and NIST PQC (ML-KEM, ML-DSA, SLH-DSA).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `0.3.3 (MulanPSL-2.0)` |
| Default enabled | `Modular compile-time selection` |
| ML-KEM (TLS 1.3) | Native ML-KEM + Hybrid |
| ML-DSA signatures | Native ML-DSA & SLH-DSA |
| X.509 / Certificates | Supported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Integration with mainstream Nginx/OpenSSH requires provider/engine integration or application-level linking.

## Upgrade & migration path

Evaluate openHiTLS on openEuler 25.03+ for unified GM/T + PQC compliance architectures.

## Verification command

```bash
ldconfig -p | grep -i hitls
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| openEuler Ecosystem | `0.2+` | capable | Unified GM/T + NIST PQC library |

## Related entries

- [[tongsuo]] (compares-with)
