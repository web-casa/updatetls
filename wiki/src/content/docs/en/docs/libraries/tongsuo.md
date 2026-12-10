---
id: tongsuo
kind: library
status: published
topic: libraries
title: Tongsuo (铜锁 · GM/T + PQC)
description: Open-source cryptography library (formerly BabaSSL). Tongsuo 8.5.0 migrates to OpenSSL 3.5.4 and delivers live-verified GB/T 38636 TLCP 1.1 dual-cert NTLS, IETF RFC 8998 TLS 1.3 Sh
summary: Open-source cryptography library (formerly BabaSSL). Tongsuo 8.5.0 migrates to OpenSSL 3.5.4 and delivers live-verified GB/T 38636 TLCP 1.1 dual-cert NTLS, IETF RFC 8998 TLS 1.3 ShangMi (TLS_SM4_GCM_SM3 + curveSM2), and native hybrid curveSM2MLKEM768 / X25519MLKEM768 PQC.
evidence: live_tested
aliases:
  - tongsuo
  - babassl
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-25-03
  - type: compares-with
    target: openhitls
  - type: compares-with
    target: gmssl
sources:
  - src-tongsuo
gotcha: Tongsuo 8.5.0 strict RFC 8998 (`enable_sm_tls13_strict`) mandates `curveSM2` and rejects `curveSM2MLKEM768`; hybrid SM4 + `curveSM2MLKEM768` works in non-strict TLS 1.3 mode (Tongsuo-specific, not RFC 8998 strict or NIST IR 8547).
upgradePath: Build Tongsuo 8.5.0 with `./config --prefix=/opt/tongsuo --libdir=lib enable-ntls no-tests` and verify endpoints via `scripts/build-tongsuo.sh --install-tongsuo --test` or `Dockerfile.tongsuo`.
pqcStatus: capable
verificationTier: live_tested_ci
runtimeTestRequired: true
minPqcVersion: 8.5.0 (OpenSSL 3.5.4 base · ML-KEM / curveSM2MLKEM768 / ML-DSA)
defaultEnabledVersion: 8.5.0 (`enable-ntls` for TLCP; TLS 1.3 ML-KEM & curveSM2MLKEM768 native)
capabilities:
  mlKemTls: Live-verified X25519MLKEM768 & curveSM2MLKEM768 (8.5.0)
  mlDsaSig: Native ML-DSA & SLH-DSA (8.5.0 / OpenSSL 3.5.4 base)
  x509MlDsa: Dual-cert TLCP 1.1 + RFC 8998 + ML-DSA
  mtcSupport: Unsupported
verifyCommand: /opt/tongsuo/bin/openssl version -a && updatetls-tongsuo tlcp-probe --target 127.0.0.1:443 --mode all --ca-file ca.pem
versionCommand: /opt/tongsuo/bin/openssl version
identifiers:
  cpe: cpe:2.3:a:tongsuo:tongsuo:-
  packages:
    - tongsuo
distroRows:
  - target: Tongsuo 8.5.0 (OpenSSL 3.5.4 base)
    version: 8.5.0 (commit 80cfbe3)
    status: capable
    note:
      en: "Live-tested by UpdateTLS CGO harness: TLCP 1.1 independent dual-cert verification, RFC 8998 strict SM4+curveSM2, and TLS 1.3 SM4/AES + curveSM2MLKEM768."
      zh: UpdateTLS CGO 真机/容器实测通过：TLCP 1.1 独立双证书验签、RFC 8998 严格模式（SM4+curveSM2）及 TLS 1.3 SM4/AES + curveSM2MLKEM768 混合握手。
versionRanges:
  productFamily: tongsuo
  scheme: semver
  packages:
    - tongsuo
  aliases:
    - tongsuo
    - babassl
  rules:
    - id: tongsuo-850-pqc-gm
      min: 8.5.0
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - curveSM2MLKEM768
        - ML-DSA
        - SLH-DSA
        - TLCP-1.1
        - TLS_SM4_GCM_SM3
      label: "Capable (Tongsuo 8.5.0 OpenSSL 3.5.4 Base: ML-KEM, curveSM2MLKEM768, TLCP 1.1 & RFC 8998)"
    - id: tongsuo-840-gm-only
      min: 8.4.0
      maxExclusive: 8.5.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - TLCP-1.1
        - TLS_SM4_GCM_SM3
      label: GM/T Classical Only (Tongsuo 8.4.x Supports TLCP/RFC 8998; Upgrade to 8.5.0 for ML-KEM)
    - id: tongsuo-below-840
      maxExclusive: 8.4.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Legacy Tongsuo (< 8.4.0)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-tongsuo}
Open-source cryptography library (formerly BabaSSL). Tongsuo 8.5.0 migrates to OpenSSL 3.5.4 and delivers live-verified GB/T 38636 TLCP 1.1 dual-cert NTLS, IETF RFC 8998 TLS 1.3 ShangMi (TLS_SM4_GCM_SM3 + curveSM2), and native hybrid curveSM2MLKEM768 / X25519MLKEM768 PQC.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `8.5.0 (OpenSSL 3.5.4 base · ML-KEM / curveSM2MLKEM768 / ML-DSA)` |
| Default enabled | `8.5.0 (`enable-ntls` for TLCP; TLS 1.3 ML-KEM & curveSM2MLKEM768 native)` |
| ML-KEM (TLS 1.3) | Live-verified X25519MLKEM768 & curveSM2MLKEM768 (8.5.0) |
| ML-DSA signatures | Native ML-DSA & SLH-DSA (8.5.0 / OpenSSL 3.5.4 base) |
| X.509 / Certificates | Dual-cert TLCP 1.1 + RFC 8998 + ML-DSA |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Tongsuo 8.5.0 strict RFC 8998 (`enable_sm_tls13_strict`) mandates `curveSM2` and rejects `curveSM2MLKEM768`; hybrid SM4 + `curveSM2MLKEM768` works in non-strict TLS 1.3 mode (Tongsuo-specific, not RFC 8998 strict or NIST IR 8547).

## Upgrade & migration path

Build Tongsuo 8.5.0 with `./config --prefix=/opt/tongsuo --libdir=lib enable-ntls no-tests` and verify endpoints via `scripts/build-tongsuo.sh --install-tongsuo --test` or `Dockerfile.tongsuo`.

## Verification command

```bash
/opt/tongsuo/bin/openssl version -a && updatetls-tongsuo tlcp-probe --target 127.0.0.1:443 --mode all --ca-file ca.pem
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Tongsuo 8.5.0 (OpenSSL 3.5.4 base) | `8.5.0 (commit 80cfbe3)` | capable | Live-tested by UpdateTLS CGO harness: TLCP 1.1 independent dual-cert verification, RFC 8998 strict SM4+curveSM2, and TLS 1.3 SM4/AES + curveSM2MLKEM768. |

## Related entries

- [[openeuler-25-03]] (related)
- [[openhitls]] (compares-with)
- [[gmssl]] (compares-with)
