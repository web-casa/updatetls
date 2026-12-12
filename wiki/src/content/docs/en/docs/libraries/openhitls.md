---
id: openhitls
kind: library
status: published
topic: libraries
title: openHiTLS (国产开源密码库)
description: "openHiTLS post-quantum and GM/T library reference: modular open-source TLS stack supporting SM2/SM3/SM4/TLCP alongside NIST ML-KEM, ML-DSA, and SLH-DSA."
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

- **Not a drop-in replacement for system `libssl.so.3`**: openHiTLS uses its own modular C API and build system; existing Nginx, Apache, or OpenSSH binaries will not automatically use it without an OpenSSL Provider bridge or application-level linking.
- **Distinguish GM/T TLCP 1.1 from RFC 8998**: When deploying in Chinese domestic-crypto (GM/T) environments, decide upfront whether clients require dual-certificate TLCP 1.1 (SM2 signing + encryption certs) or TLS 1.3 + SM2/SM3/SM4 (RFC 8998).
- **Compile-time feature flags**: ML-KEM, ML-DSA, SLH-DSA, and GM/T modules can be toggled independently at build time; verify enabled algorithms in the compiled artifact rather than assuming defaults.

## Upgrade & migration path

1. Evaluate **openHiTLS 0.3.3+** on **openEuler 25.03+** or dedicated Linux containers when you need a single MulanPSL-2.0 library covering both GM/T (SM2/SM3/SM4/TLCP) and NIST PQC (ML-KEM/ML-DSA/SLH-DSA).
2. For drop-in Nginx reverse-proxy gateways requiring immediate TLCP 1.1 dual-certificate termination, compare with [[tongsuo]] and review the [GM/TLCP Dual-Certificate Troubleshooting Guide](/en/docs/guides/gm-tlcp-dual-cert-troubleshooting/).

## Verification command

```bash
# Verify shared library installation and linked runtime
ldconfig -p | grep -i hitls
pkg-config --modversion openhitls 2>/dev/null || true
```

Expected result: `libhitls_tls.so` and `libhitls_crypto.so` present in `ldconfig -p` with version `>= 0.3.0`.

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| openEuler Ecosystem | `0.2+` | capable | Unified GM/T + NIST PQC library |

## Related entries

- [[tongsuo]] (compares-with)
