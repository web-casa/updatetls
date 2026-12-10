---
id: alpine-3-24
kind: distro
status: published
topic: distros
title: Alpine Linux 3.24 (musl)
description: "Live-tested on OVH-PVE (including true `link_down=1` air-gapped offline execution and non-root `utuser`): Alpine 3.24 pairs OpenSSL 3.5+ with lightweight musl libc for modern conta"
summary: "Live-tested on OVH-PVE (including true `link_down=1` air-gapped offline execution and non-root `utuser`): Alpine 3.24 pairs OpenSSL 3.5+ with lightweight musl libc for modern container base images."
evidence: live_tested
aliases:
  - alpine-3-24
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
sources:
  - src-alpine-3-24
gotcha: Many glibc-linked CLI tools crash on Alpine musl containers; UpdateTLS static `CGO_ENABLED=0` binaries run with zero shared libraries.
upgradePath: Migrate older `alpine:3.19`/`3.20` Dockerfiles (OpenSSL 3.1/3.3) to `alpine:3.24` and re-probe exposed container ports.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 3.22+ (OpenSSL 3.5)
defaultEnabledVersion: 3.24 (OpenSSL 3.5+ on musl)
capabilities:
  mlKemTls: Default (OpenSSL 3.5+)
  mlDsaSig: OpenSSL 3.5+
  x509MlDsa: OpenSSL 3.5+
  mtcSupport: Not yet verified
verifyCommand: openssl version && updatetls probe --out /tmp/alpine-audit
versionCommand: cat /etc/alpine-release
identifiers:
  cpe: cpe:2.3:o:alpinelinux:alpine_linux:3.24
  repology: alpine_edge
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: musl + OpenSSL 3.5+ native ML-KEM
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.5.x (musl)
    status: default
    note:
      en: ML-KEM native on musl
      zh: musl 环境下原生支持 ML-KEM
  - target: UpdateTLS Static CLI
    version: 0 NEEDED
    status: default
    note:
      en: Verified air-gapped & non-root 0700/0600
      zh: 已实测断网与非 root 0700/0600 落盘
generatorPreset:
  os: debian-13
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-alpine-3-24}
Live-tested on OVH-PVE (including true `link_down=1` air-gapped offline execution and non-root `utuser`): Alpine 3.24 pairs OpenSSL 3.5+ with lightweight musl libc for modern container base images.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.22+ (OpenSSL 3.5)` |
| Default enabled | `3.24 (OpenSSL 3.5+ on musl)` |
| ML-KEM (TLS 1.3) | Default (OpenSSL 3.5+) |
| ML-DSA signatures | OpenSSL 3.5+ |
| X.509 / Certificates | OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Many glibc-linked CLI tools crash on Alpine musl containers; UpdateTLS static `CGO_ENABLED=0` binaries run with zero shared libraries.

## Upgrade & migration path

Migrate older `alpine:3.19`/`3.20` Dockerfiles (OpenSSL 3.1/3.3) to `alpine:3.24` and re-probe exposed container ports.

## Verification command

```bash
openssl version && updatetls probe --out /tmp/alpine-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.x (musl)` | default | ML-KEM native on musl |
| UpdateTLS Static CLI | `0 NEEDED` | default | Verified air-gapped & non-root 0700/0600 |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
