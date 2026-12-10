---
id: chrome-chromium
kind: edge-client
status: published
topic: edge-clients
title: Google Chrome / Edge (Chromium)
description: Chrome 131+ enables `X25519MLKEM768` globally by default. On Dec 3, 2026, Google announced Chrome 164+ will distrust ECDSA P-256 CA keys starting March 15, 2027, and published Quan
summary: Chrome 131+ enables `X25519MLKEM768` globally by default. On Dec 3, 2026, Google announced Chrome 164+ will distrust ECDSA P-256 CA keys starting March 15, 2027, and published Quantum-resistant Root Program Policy 1.0.0.
evidence: official
aliases:
  - chrome-chromium
  - chrome
  - chromium
  - edge
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-chrome-chromium
gotcha: Sites using HSTS with an affected ECDSA P-256 intermediate or root CA will display an unbypassable full-page security block on March 15, 2027. Check your exact verified paths on `/chrome-2027/`.
upgradePath: Audit your public domains with UpdateTLS `/chrome-2027/` (embedded Chrome Root Store v45) and rotate any P-256 CA chain before Q1 2027.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: Chrome 131+ (X25519MLKEM768)
defaultEnabledVersion: Chrome 131+ default; Chrome 164+ Mar 15, 2027 P-256 CA distrust
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: Chrome Root Program 1.0.0
  x509MlDsa: MTC track
  mtcSupport: Quantum-resistant Root Program 1.0.0
verifyCommand: updatetls scan --host your-domain.com
versionCommand: chrome://version
identifiers:
  cpe: cpe:2.3:a:google:chrome:-
  repology: chromium
distroRows:
  - target: Chrome 131+ / Edge 131+
    version: BoringSSL
    status: default
    note:
      en: X25519MLKEM768 enabled on TCP & QUIC
      zh: TCP 与 QUIC 默认启用 X25519MLKEM768
  - target: Chrome 164+ (Mar 15, 2027)
    version: Root Program Policy
    status: partial
    note:
      en: Distrusts ECDSA P-256 CA keys
      zh: 停止信任 ECDSA P-256 CA 密钥
versionRanges:
  productFamily: chrome
  scheme: numeric
  packages: []
  aliases:
    - chrome
    - chromium
    - chrome-chromium
    - edge
  rules:
    - id: chrome-131-mlkem
      min: 131.0.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Default Enabled (Chrome 131+ Standard X25519MLKEM768)
    - id: chrome-124-kyber
      min: 124.0.0
      maxExclusive: 131.0.0
      state: interim
      evidenceState: capable
      algorithms:
        - X25519Kyber768Draft00
      label: Interim Draft (Chrome 124–130 X25519Kyber768Draft00)
    - id: chrome-below-124
      maxExclusive: 124.0.0
      state: unsupported
      evidenceState: classical_only
      algorithms: []
      label: Classical Only (Chrome < 124)
---

## PQC readiness assessment

:::claim{level=official source=src-chrome-chromium}
Chrome 131+ enables `X25519MLKEM768` globally by default. On Dec 3, 2026, Google announced Chrome 164+ will distrust ECDSA P-256 CA keys starting March 15, 2027, and published Quantum-resistant Root Program Policy 1.0.0.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Chrome 131+ (X25519MLKEM768)` |
| Default enabled | `Chrome 131+ default; Chrome 164+ Mar 15, 2027 P-256 CA distrust` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | Chrome Root Program 1.0.0 |
| X.509 / Certificates | MTC track |
| Merkle Tree Certs (MTC) | Quantum-resistant Root Program 1.0.0 |

## Key caveats & gotchas

Sites using HSTS with an affected ECDSA P-256 intermediate or root CA will display an unbypassable full-page security block on March 15, 2027. Check your exact verified paths on `/chrome-2027/`.

## Upgrade & migration path

Audit your public domains with UpdateTLS `/chrome-2027/` (embedded Chrome Root Store v45) and rotate any P-256 CA chain before Q1 2027.

## Verification command

```bash
updatetls scan --host your-domain.com
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Chrome 131+ / Edge 131+ | `BoringSSL` | default | X25519MLKEM768 enabled on TCP & QUIC |
| Chrome 164+ (Mar 15, 2027) | `Root Program Policy` | partial | Distrusts ECDSA P-256 CA keys |

## Related entries

- [[openssl-3-5]] (related)
- [[boringssl]] (related)
