---
id: traefik
kind: webserver
status: published
topic: webservers
title: Traefik Proxy
description: Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+.
summary: Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+.
evidence: official
aliases:
  - traefik
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: go-1-27
  - type: related
    target: debian-13
sources:
  - src-traefik
gotcha: Explicit `tls.options.curvePreferences` in Traefik dynamic config (e.g. `CurveP384`, `X25519`) overrides Go’s default and silently strips `X25519MLKEM768`.
upgradePath: Upgrade to Traefik v3.4+ (verify Go build version via `updatetls probe` `debug/buildinfo`) and remove classical-only `curvePreferences`.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: v3.3+ (compiled with Go 1.24+)
defaultEnabledVersion: v3.4+ (Go 1.24–1.27 default X25519MLKEM768)
capabilities:
  mlKemTls: Default (Go 1.24+)
  mlDsaSig: Go 1.27 builds
  x509MlDsa: Go 1.27 builds
  mtcSupport: Upstream tracking
verifyCommand: traefik version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
versionCommand: traefik version
identifiers:
  cpe: cpe:2.3:a:traefik:traefik:-
  repology: traefik
distroRows:
  - target: Docker / K8s
    version: v3.4+ (Go 1.24+)
    status: default
    note:
      en: Independent of container base OS OpenSSL
      zh: 不依赖容器基础镜像 OpenSSL 版本
versionRanges:
  productFamily: traefik
  scheme: semver
  packages:
    - traefik
  aliases:
    - traefik
  rules:
    - id: traefik-34-default
      min: 3.4.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (Traefik 3.4+ Built on Go 1.24+ Default X25519MLKEM768)
    - id: traefik-below-34
      maxExclusive: 3.4.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older Traefik (< 3.4; Verify Embedded Go Toolchain)
---

## PQC readiness assessment

:::claim{level=official source=src-traefik}
Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `v3.3+ (compiled with Go 1.24+)` |
| Default enabled | `v3.4+ (Go 1.24–1.27 default X25519MLKEM768)` |
| ML-KEM (TLS 1.3) | Default (Go 1.24+) |
| ML-DSA signatures | Go 1.27 builds |
| X.509 / Certificates | Go 1.27 builds |
| Merkle Tree Certs (MTC) | Upstream tracking |

## Key caveats & gotchas

Explicit `tls.options.curvePreferences` in Traefik dynamic config (e.g. `CurveP384`, `X25519`) overrides Go’s default and silently strips `X25519MLKEM768`.

## Upgrade & migration path

Upgrade to Traefik v3.4+ (verify Go build version via `updatetls probe` `debug/buildinfo`) and remove classical-only `curvePreferences`.

## Verification command

```bash
traefik version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Docker / K8s | `v3.4+ (Go 1.24+)` | default | Independent of container base OS OpenSSL |

## Related entries

- [[go-1-27]] (prerequisite)
- [[debian-13]] (related)
