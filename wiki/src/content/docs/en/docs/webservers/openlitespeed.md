---
id: openlitespeed
kind: webserver
status: published
topic: webservers
title: OpenLiteSpeed
description: Statically bundles its own BoringSSL build — completely independent of host OpenSSL upgrades.
summary: Statically bundles its own BoringSSL build — completely independent of host OpenSSL upgrades.
evidence: official
aliases:
  - openlitespeed
  - ols
  - litespeed
lastReviewed: 2026-12-04
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: boringssl
  - type: related
    target: debian-13
sources:
  - src-openlitespeed
gotcha: Upgrading a host to Debian 13 / OpenSSL 3.5 has zero effect on OpenLiteSpeed. Always verify its actual port 443 negotiation live.
upgradePath: Upgrade OpenLiteSpeed directly from LiteSpeed’s official repo to >= 1.8.4 and verify with `updatetls probe --target`.
pqcStatus: partial
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: 1.8.3+ (Bundled BoringSSL)
defaultEnabledVersion: 1.8.4+
capabilities:
  mlKemTls: Via bundled BoringSSL
  mlDsaSig: Depends on BoringSSL build
  x509MlDsa: Depends on build
  mtcSupport: Not yet verified
verifyCommand: /usr/local/lsws/bin/openlitespeed -v && updatetls probe --target 127.0.0.1:443
versionCommand: /usr/local/lsws/bin/lshttpd -v
identifiers:
  cpe: cpe:2.3:a:litespeedtech:openlitespeed:-
distroRows:
  - target: LiteSpeed Official Repo
    version: 1.8.4+
    status: capable
    note:
      en: Verify live 0x11EC negotiation
      zh: 请实测确认 0x11EC 协商生效
  - target: 1.7.x / 1.8.1
    version: Older BoringSSL
    status: unsupported
    note:
      en: Predates standardized ML-KEM
      zh: 早于标准化 ML-KEM 码点
generatorPreset:
  os: debian-13
  service: openlitespeed
versionRanges:
  productFamily: openlitespeed
  scheme: semver
  packages:
    - openlitespeed
  aliases:
    - openlitespeed
    - ols
    - litespeed
  rules:
    - id: ols-183-conditional
      min: 1.8.3
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Bundled BoringSSL Build — Verify Live Negotiation)
    - id: ols-older
      maxExclusive: 1.8.3
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older OpenLiteSpeed (< 1.8.3; Verify Live Handshake)
---

## PQC readiness assessment

:::claim{level=official source=src-openlitespeed}
Statically bundles its own BoringSSL build — completely independent of host OpenSSL upgrades.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `1.8.3+ (Bundled BoringSSL)` |
| Default enabled | `1.8.4+` |
| ML-KEM (TLS 1.3) | Via bundled BoringSSL |
| ML-DSA signatures | Depends on BoringSSL build |
| X.509 / Certificates | Depends on build |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Upgrading a host to Debian 13 / OpenSSL 3.5 has zero effect on OpenLiteSpeed. Always verify its actual port 443 negotiation live.

## Upgrade & migration path

Upgrade OpenLiteSpeed directly from LiteSpeed’s official repo to >= 1.8.4 and verify with `updatetls probe --target`.

## Verification command

```bash
/usr/local/lsws/bin/openlitespeed -v && updatetls probe --target 127.0.0.1:443
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| LiteSpeed Official Repo | `1.8.4+` | capable | Verify live 0x11EC negotiation |
| 1.7.x / 1.8.1 | `Older BoringSSL` | unsupported | Predates standardized ML-KEM |

## Related entries

- [[boringssl]] (prerequisite)
- [[debian-13]] (related)
