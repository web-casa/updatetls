---
id: gmssl
kind: library
status: published
topic: libraries
title: GmSSL (国密密码库)
description: Widely deployed Chinese GM/T cryptography library supporting SM2/SM3/SM4/SM9/ZUC, TLCP, and hash-based post-quantum signatures (LMS/XMSS).
summary: Widely deployed Chinese GM/T cryptography library supporting SM2/SM3/SM4/SM9/ZUC, TLCP, and hash-based post-quantum signatures (LMS/XMSS).
evidence: official
aliases:
  - gmssl
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: compares-with
    target: tongsuo
sources:
  - src-gmssl
gotcha: GmSSL 3.x is an independent codebase (no longer an OpenSSL fork); do not confuse it with GmSSL 2.x OpenSSL drop-in replacements.
upgradePath: Track Chinese NGCC PQC standardization alongside GmSSL 3.x updates for hybrid GM + PQC migration.
pqcStatus: partial
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 3.1+ (SM2/SM3/SM4/TLCP + LMS/XMSS)
defaultEnabledVersion: GM/T default; stateful hash-based PQ
capabilities:
  mlKemTls: Tracking NGCC / PQC
  mlDsaSig: LMS / XMSS stateful PQ
  x509MlDsa: SM2 X.509 / TLCP
  mtcSupport: Unsupported
verifyCommand: gmssl version
versionCommand: gmssl version
identifiers:
  cpe: cpe:2.3:a:gmssl:gmssl:-
  packages:
    - gmssl
distroRows:
  - target: GM/T Applications
    version: 3.1+
    status: partial
    note:
      en: Full GM/T + LMS/XMSS
      zh: 完整国密 + 哈希后量子签名
versionRanges:
  productFamily: gmssl
  scheme: semver
  packages:
    - gmssl
  aliases:
    - gmssl
  rules:
    - id: gmssl-31-gm-hashsig
      min: 3.1.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - TLCP-1.1
        - LMS
        - XMSS
      label: GM/T + Stateful Hash Signatures (No TLS 1.3 ML-KEM)
    - id: gmssl-below-31
      maxExclusive: 3.1.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Classical GM/T Only (< GmSSL 3.1)
---

## PQC readiness assessment

:::claim{level=official source=src-gmssl}
Widely deployed Chinese GM/T cryptography library supporting SM2/SM3/SM4/SM9/ZUC, TLCP, and hash-based post-quantum signatures (LMS/XMSS).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.1+ (SM2/SM3/SM4/TLCP + LMS/XMSS)` |
| Default enabled | `GM/T default; stateful hash-based PQ` |
| ML-KEM (TLS 1.3) | Tracking NGCC / PQC |
| ML-DSA signatures | LMS / XMSS stateful PQ |
| X.509 / Certificates | SM2 X.509 / TLCP |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

GmSSL 3.x is an independent codebase (no longer an OpenSSL fork); do not confuse it with GmSSL 2.x OpenSSL drop-in replacements.

## Upgrade & migration path

Track Chinese NGCC PQC standardization alongside GmSSL 3.x updates for hybrid GM + PQC migration.

## Verification command

```bash
gmssl version
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| GM/T Applications | `3.1+` | partial | Full GM/T + LMS/XMSS |

## Related entries

- [[tongsuo]] (compares-with)
