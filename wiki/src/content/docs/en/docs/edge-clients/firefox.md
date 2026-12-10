---
id: firefox
kind: edge-client
status: published
topic: edge-clients
title: Mozilla Firefox
description: Firefox 132+ ships `X25519MLKEM768` enabled by default via Mozilla NSS over both TLS 1.3 TCP and HTTP/3 QUIC.
summary: Firefox 132+ ships `X25519MLKEM768` enabled by default via Mozilla NSS over both TLS 1.3 TCP and HTTP/3 QUIC.
evidence: official
aliases:
  - firefox
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-firefox
gotcha: Enterprise GPO/policies (`security.tls.enable_kyber` legacy pref vs modern ML-KEM pref) or TLS-inspecting corporate proxies can strip hybrid ClientHello extensions.
upgradePath: Ensure Firefox ESR/Release >= 132 and verify end-to-end negotiation with servers offering X25519MLKEM768.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: Firefox 132+ (X25519MLKEM768)
defaultEnabledVersion: Firefox 132+ (NSS 3.105+)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: NSS 3.112+
  x509MlDsa: Experimental
  mtcSupport: Tracking IETF PLANTS
verifyCommand: updatetls scan --host mozilla.org
versionCommand: about:support
identifiers:
  cpe: cpe:2.3:a:mozilla:firefox:-
  repology: firefox
distroRows:
  - target: Firefox 132+ / ESR 140+
    version: NSS 3.105+
    status: default
    note:
      en: X25519MLKEM768 enabled by default
      zh: 默认启用 X25519MLKEM768
versionRanges:
  productFamily: firefox
  scheme: numeric
  packages: []
  aliases:
    - firefox
  rules:
    - id: firefox-132-mlkem
      min: 132.0.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Default Enabled (Firefox 132+ Standard X25519MLKEM768)
    - id: firefox-below-132
      maxExclusive: 132.0.0
      state: unsupported
      evidenceState: classical_only
      algorithms: []
      label: Classical Only (Firefox < 132)
---

## PQC readiness assessment

:::claim{level=official source=src-firefox}
Firefox 132+ ships `X25519MLKEM768` enabled by default via Mozilla NSS over both TLS 1.3 TCP and HTTP/3 QUIC.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Firefox 132+ (X25519MLKEM768)` |
| Default enabled | `Firefox 132+ (NSS 3.105+)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | NSS 3.112+ |
| X.509 / Certificates | Experimental |
| Merkle Tree Certs (MTC) | Tracking IETF PLANTS |

## Key caveats & gotchas

Enterprise GPO/policies (`security.tls.enable_kyber` legacy pref vs modern ML-KEM pref) or TLS-inspecting corporate proxies can strip hybrid ClientHello extensions.

## Upgrade & migration path

Ensure Firefox ESR/Release >= 132 and verify end-to-end negotiation with servers offering X25519MLKEM768.

## Verification command

```bash
updatetls scan --host mozilla.org
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Firefox 132+ / ESR 140+ | `NSS 3.105+` | default | X25519MLKEM768 enabled by default |

## Related entries

- [[openssl-3-5]] (related)
- [[boringssl]] (related)
