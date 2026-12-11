---
id: boringssl
kind: library
status: published
topic: libraries
title: BoringSSL (Google)
description: Google’s OpenSSL fork powering Chrome, Envoy, Cloudflare Pingora/Quiche ecosystems, and OpenLiteSpeed; one of the earliest production implementations of X25519MLKEM768 and Chrome MTC.
summary: Google’s OpenSSL fork powering Chrome, Envoy, Cloudflare Pingora/Quiche ecosystems, and OpenLiteSpeed; one of the earliest production implementations of X25519MLKEM768 and Chrome MTC.
evidence: official
aliases:
  - boringssl
lastReviewed: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx
  - type: related
    target: envoy
sources:
  - src-boringssl
gotcha: BoringSSL has no semver release tags and is usually statically linked into Envoy/OpenLiteSpeed/Node/gRPC — host OpenSSL version tells you nothing about BoringSSL-linked apps.
upgradePath: Track the parent application release (e.g., Envoy 1.33+, OpenLiteSpeed 1.8.4+) and verify live wire negotiation. For statically compiling BoringSSL into Nginx on legacy LTS distributions (`CMake + Ninja + -lstdc++`), see [[legacy-os-custom-openssl]].
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 2024-Q3+ (X25519MLKEM768)
defaultEnabledVersion: HEAD (Used in Chrome, Envoy, OpenLiteSpeed)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: ML-DSA-65/87
  x509MlDsa: Experimental / MTC track
  mtcSupport: Active Chrome MTC track
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com"
versionCommand: bssl version
identifiers:
  cpe: cpe:2.3:a:google:boringssl:-
distroRows:
  - target: Chrome / Chromium
    version: Bundled
    status: default
    note:
      en: X25519MLKEM768 enabled globally
      zh: 全局默认启用 X25519MLKEM768
  - target: Envoy / OpenLiteSpeed
    version: Static link
    status: capable
    note:
      en: Depends on build commit & listener config
      zh: 取决于构建提交与监听器配置
generatorPreset:
  os: debian-12
  service: openlitespeed
versionRanges:
  productFamily: boringssl
  scheme: numeric
  packages: []
  aliases:
    - boringssl
  rules:
    - id: boringssl-202409-mlkem
      min: "0.20240900"
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (BoringSSL 2024-09+ X25519MLKEM768)
    - id: boringssl-older
      maxExclusive: "0.20240900"
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older BoringSSL Snapshot (Verify Live Handshake)
---

## PQC readiness assessment

:::claim{level=official source=src-boringssl}
Google’s OpenSSL fork powering Chrome, Envoy, Cloudflare Pingora/Quiche ecosystems, and OpenLiteSpeed; one of the earliest production implementations of X25519MLKEM768 and Chrome MTC.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `2024-Q3+ (X25519MLKEM768)` |
| Default enabled | `HEAD (Used in Chrome, Envoy, OpenLiteSpeed)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | ML-DSA-65/87 |
| X.509 / Certificates | Experimental / MTC track |
| Merkle Tree Certs (MTC) | Active Chrome MTC track |

## Key caveats & gotchas

BoringSSL has no semver release tags and is usually statically linked into Envoy/OpenLiteSpeed/Node/gRPC — host OpenSSL version tells you nothing about BoringSSL-linked apps.

## Upgrade & migration path

Track the parent application release (e.g., Envoy 1.33+, OpenLiteSpeed 1.8.4+) and verify live wire negotiation. For statically compiling BoringSSL into Nginx on legacy LTS distributions (`CMake + Ninja + -lstdc++`), see [[legacy-os-custom-openssl]].

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Chrome / Chromium | `Bundled` | default | X25519MLKEM768 enabled globally |
| Envoy / OpenLiteSpeed | `Static link` | capable | Depends on build commit & listener config |
