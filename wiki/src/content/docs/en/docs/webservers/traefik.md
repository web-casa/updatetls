---
id: traefik
kind: webserver
status: published
topic: webservers
title: Traefik Proxy
description: Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+.
summary: Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+.
evidence: live_tested
aliases:
  - traefik
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: go-1-27
  - type: related
    target: debian-13
sources:
  - src-traefik
gotcha: "Explicit `tls.options.curvePreferences` in Traefik dynamic config overrides Go's default and strips `X25519MLKEM768` if omitted. Live Lab finding (Traefik v3.6.25 / Go 1.26.5): `curvePreferences` accepts `X25519MLKEM768` (including strict PQC-only enforcement), while passing `SecP256r1MLKEM768` throws `invalid CurveID in curvePreferences` and breaks router TLS!"
upgradePath: Upgrade to Traefik v3.6+ (live-verified in UpdateTLS Lab across `pqc-preferred`, `modern`, and `pqc-required` with dynamic hot-reload rollback) and keep `X25519MLKEM768` in `curvePreferences`.
pqcStatus: default
verificationTier: live_tested_ci
generatorPreset:
  os: alpine-3-24
  service: traefik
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

:::claim{level=live_tested source=src-traefik}
Cloud-native Go reverse proxy & Kubernetes Ingress controller; inherits Go `crypto/tls` hybrid ML-KEM automatically when compiled with Go 1.24+. Verified live in UpdateTLS Lab (`traefik:v3.6` / v3.6.25 on Go 1.26.5) across `pqc-preferred`, `modern` (TLS 1.2 rejected), and `pqc-required` (classical X25519 rejected via explicit `curvePreferences: ["X25519MLKEM768"]`) with live file-provider rollback.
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
