---
id: alpine-3-22
kind: distro
status: published
topic: distros
title: Alpine Linux 3.22 (musl)
description: First stable Alpine release shipping native OpenSSL 3.5 LTS and OpenSSH 10.0p1 by default (`main` repository security support through May 2027; `community` supported until next release).
summary: First stable Alpine release shipping native OpenSSL 3.5 LTS and OpenSSH 10.0p1 by default (`main` repository security support through May 2027; `community` supported until next release).
evidence: official
aliases:
  - alpine-3-22
  - alpine3.22
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: alpine-3-24
  - type: related
    target: nginx
sources:
  - src-alpine-3-22
gotcha: Upgrading a container base image from `alpine:3.21` (OpenSSL 3.3) to `alpine:3.22` (OpenSSL 3.5) enables native ML-KEM at the library layer, but explicit `ssl_ecdh_curve` directives in Nginx or older vendored libraries still prevent PQC negotiation.
upgradePath: Upgrade container images pinned to `alpine:3.20`/`3.21` to at least `alpine:3.22` (or `alpine:3.24`), then verify live handshakes with `updatetls image-scan` and `updatetls probe`.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: "3.22"
defaultEnabledVersion: "3.22 (OpenSSL 3.5 + OpenSSH 10.0p1)"
capabilities:
  mlKemTls: Default (OpenSSL 3.5 LTS)
  mlDsaSig: Supported (OpenSSL 3.5 LTS)
  x509MlDsa: Supported
  mtcSupport: Not yet verified
verifyCommand: cat /etc/alpine-release && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: cat /etc/alpine-release
identifiers:
  cpe: cpe:2.3:o:alpinelinux:alpine_linux:3.22
  repology: alpine_3_22
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Main repo security support through 2027-05 (community until next release); first stable Alpine branch with native OpenSSL 3.5 LTS + OpenSSH 10.0p1
distroRows:
  - target: OpenSSL
    version: 3.5.x
    status: default
    note:
      en: Native FIPS 203 ML-KEM & FIPS 204 ML-DSA in default provider
      zh: 默认 Provider 原生支持 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA
  - target: OpenSSH
    version: 10.0p1+
    status: default
    note:
      en: mlkem768x25519-sha256 preferred by default
      zh: 默认优先协商 mlkem768x25519-sha256
generatorPreset:
  os: alpine-3-24
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-alpine-3-22}
Alpine Linux 3.22 (`main` repository security support through May 2027; `community` packages supported only until the next stable release) is the milestone stable Alpine release that upgraded the system cryptographic stack to OpenSSL 3.5 LTS and OpenSSH 10.0p1, making it the minimum Alpine container base for native ML-KEM.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.22` |
| Default enabled | `3.22 (OpenSSL 3.5 + OpenSSH 10.0p1)` |
| ML-KEM (TLS 1.3) | Default (OpenSSL 3.5 LTS) |
| ML-DSA signatures | Supported (OpenSSL 3.5 LTS) |
| X.509 / Certificates | Supported |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Many Dockerfiles still pin `alpine:3.20` or `alpine:3.21` (which ship OpenSSL 3.3 without native ML-KEM). Moving to `alpine:3.22+` unlocks [[openssl-3-5]], but remember that Nginx configs restricting `ssl_ecdh_curve` or apps bundling their own TLS library must still be audited separately.

## Upgrade & migration path

Upgrade production Docker base images to `alpine:3.22` or newer ([[alpine-3-24]]), and run `updatetls image-scan` in CI to catch layers carrying older OpenSSL/Go builds.

## Verification command

```bash
cat /etc/alpine-release && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | Native FIPS 203 ML-KEM & FIPS 204 ML-DSA in default provider |
| OpenSSH | `10.0p1+` | default | mlkem768x25519-sha256 preferred by default |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[alpine-3-24]] (related)
- [[nginx]] (related)
