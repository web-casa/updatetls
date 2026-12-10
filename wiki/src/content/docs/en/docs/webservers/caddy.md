---
id: caddy
kind: webserver
status: published
topic: webservers
title: Caddy
description: Fastest zero-OS-upgrade path to post-quantum HTTPS on Rocky 8, Ubuntu 20.04/24.04, and Debian 11/12 because Caddy relies on Go’s built-in crypto/tls.
summary: Fastest zero-OS-upgrade path to post-quantum HTTPS on Rocky 8, Ubuntu 20.04/24.04, and Debian 11/12 because Caddy relies on Go’s built-in crypto/tls.
evidence: live_tested
aliases:
  - caddy
lastReviewed: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: go-1-27
  - type: related
    target: debian-13
sources:
  - src-caddy
gotcha: Older distro repo packages (like Ubuntu 24.04 Universe Caddy 2.6) were built with Go 1.22. Always verify the Go compiler version embedded in the binary.
upgradePath: Install official Caddy 2.10+ and avoid pinning classical-only curves in Caddyfile.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: false
minPqcVersion: 2.9.1 (Go 1.24 build)
defaultEnabledVersion: 2.10+ (Go 1.24–1.27)
capabilities:
  mlKemTls: Default (Go crypto/tls)
  mlDsaSig: Go 1.27 builds
  x509MlDsa: Go 1.27 builds
  mtcSupport: Tracking LE ACME MTC
verifyCommand: caddy version && go version -m "$(which caddy)" | head -n 3
versionCommand: caddy version
identifiers:
  cpe: cpe:2.3:a:caddyserver:caddy:-
  repology: caddy
  packages:
    - caddy
distroRows:
  - target: Official Caddy Repo
    version: 2.10+ (Go 1.24+)
    status: default
    note:
      en: X25519MLKEM768 out of the box
      zh: 开箱协商 X25519MLKEM768
  - target: Ubuntu 24.04 Universe
    version: 2.6.2 (Go 1.22)
    status: unsupported
    note:
      en: Replace with official repo binary
      zh: 需替换为官方源版本
generatorPreset:
  os: ubuntu-2404
  service: caddy
versionRanges:
  productFamily: caddy
  scheme: semver
  packages:
    - caddy
  aliases:
    - caddy
  rules:
    - id: caddy-210-default
      min: 2.10.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (Caddy 2.10+ Built on Go 1.24+ Default X25519MLKEM768)
    - id: caddy-below-210
      maxExclusive: 2.10.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Legacy Caddy (< 2.10; Check Compiled Go Toolchain Version)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-caddy}
Fastest zero-OS-upgrade path to post-quantum HTTPS on Rocky 8, Ubuntu 20.04/24.04, and Debian 11/12 because Caddy relies on Go’s built-in crypto/tls.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `2.9.1 (Go 1.24 build)` |
| Default enabled | `2.10+ (Go 1.24–1.27)` |
| ML-KEM (TLS 1.3) | Default (Go crypto/tls) |
| ML-DSA signatures | Go 1.27 builds |
| X.509 / Certificates | Go 1.27 builds |
| Merkle Tree Certs (MTC) | Tracking LE ACME MTC |

## Key caveats & gotchas

Older distro repo packages (like Ubuntu 24.04 Universe Caddy 2.6) were built with Go 1.22. Always verify the Go compiler version embedded in the binary.

## Upgrade & migration path

Install official Caddy 2.10+ and avoid pinning classical-only curves in Caddyfile.

## Verification command

```bash
caddy version && go version -m "$(which caddy)" | head -n 3
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Official Caddy Repo | `2.10+ (Go 1.24+)` | default | X25519MLKEM768 out of the box |
| Ubuntu 24.04 Universe | `2.6.2 (Go 1.22)` | unsupported | Replace with official repo binary |

## Related entries

- [[go-1-27]] (prerequisite)
- [[debian-13]] (related)
