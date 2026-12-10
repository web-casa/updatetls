---
id: envoy
kind: webserver
status: published
topic: webservers
title: Envoy Proxy
description: High-performance C++ service mesh & edge proxy statically linked with BoringSSL; supports `X25519MLKEM768` via `common_tls_context.tls_params.ecdh_curves`.
summary: High-performance C++ service mesh & edge proxy statically linked with BoringSSL; supports `X25519MLKEM768` via `common_tls_context.tls_params.ecdh_curves`.
evidence: live_tested
aliases:
  - envoy
  - envoyproxy
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: boringssl
  - type: related
    target: debian-13
sources:
  - src-envoy
gotcha: "Istio / Envoy control planes frequently inject explicit `ecdh_curves: [X25519, P-256]`, blocking BoringSSL’s ML-KEM capability until updated."
upgradePath: 'Upgrade to Envoy 1.34+ and configure `ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]`, then verify with `updatetls probe`.'
pqcStatus: capable
verificationTier: live_tested_ci
generatorPreset:
  os: alpine-3-24
  service: envoy
runtimeTestRequired: true
minPqcVersion: 1.33+ (BoringSSL X25519MLKEM768)
defaultEnabledVersion: 1.34+ (ecdh_curves config)
capabilities:
  mlKemTls: BoringSSL X25519MLKEM768
  mlDsaSig: BoringSSL track
  x509MlDsa: Experimental
  mtcSupport: Upstream tracking
verifyCommand: envoy --version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
versionCommand: envoy --version
identifiers:
  cpe: cpe:2.3:a:envoyproxy:envoy:-
  repology: envoy
distroRows:
  - target: Container / Istio
    version: 1.34+ (BoringSSL)
    status: capable
    note:
      en: Static BoringSSL; check ecdh_curves
      zh: 静态链接 BoringSSL，需检查 ecdh_curves
versionRanges:
  productFamily: envoy
  scheme: semver
  packages:
    - envoy
  aliases:
    - envoy
    - envoyproxy
  rules:
    - id: envoy-133-capable
      min: 1.33.0
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (Envoy 1.33+ Bundled BoringSSL X25519MLKEM768)
    - id: envoy-below-133
      maxExclusive: 1.33.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older Envoy (< 1.33)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-envoy}
High-performance C++ service mesh & edge proxy statically linked with BoringSSL; supports `X25519MLKEM768` via `common_tls_context.tls_params.ecdh_curves`. Verified live in UpdateTLS Lab (`envoyproxy/envoy:v1.36-latest` / Envoy 1.36.13 BoringSSL) with `envoy --mode validate` across `pqc-preferred`, `modern` (TLS 1.2 rejected), and `pqc-required` (classical X25519 rejected).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `1.33+ (BoringSSL X25519MLKEM768)` |
| Default enabled | `1.34+ (ecdh_curves config)` |
| ML-KEM (TLS 1.3) | BoringSSL X25519MLKEM768 |
| ML-DSA signatures | BoringSSL track |
| X.509 / Certificates | Experimental |
| Merkle Tree Certs (MTC) | Upstream tracking |

## Key caveats & gotchas

Istio / Envoy control planes frequently inject explicit `ecdh_curves: [X25519, P-256]`, blocking BoringSSL’s ML-KEM capability until updated.

## Upgrade & migration path

Upgrade to Envoy 1.34+ and configure `ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]`, then verify with `updatetls probe`.

## Verification command

```bash
envoy --version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Container / Istio | `1.34+ (BoringSSL)` | capable | Static BoringSSL; check ecdh_curves |

## Related entries

- [[boringssl]] (prerequisite)
- [[debian-13]] (related)
