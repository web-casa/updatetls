---
id: curl
kind: ssh-proxy
status: published
topic: ssh-proxies
title: curl / libcurl
description: Ubiquitous CLI & HTTP client library; PQC TLS 1.3 support depends strictly on the linked TLS backend (`curl -V`). Supports explicit `--curves X25519MLKEM768`.
summary: Ubiquitous CLI & HTTP client library; PQC TLS 1.3 support depends strictly on the linked TLS backend (`curl -V`). Supports explicit `--curves X25519MLKEM768`.
evidence: live_tested
aliases:
  - curl
  - libcurl
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
sources:
  - src-curl
gotcha: Many Linux distros ship `curl` linked to OpenSSL 3.0 or GnuTLS 3.7, causing `--curves X25519MLKEM768` to fail even when the remote server supports PQC.
upgradePath: Check `curl -V` TLS backend; on older hosts use `updatetls scan` / `updatetls probe` for independent Go 1.27 PQC verification.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Depends on TLS backend (OpenSSL 3.5 / AWS-LC / BoringSSL / NSS 3.105+)
defaultEnabledVersion: Default when linked to OpenSSL 3.5+ / AWS-LC
capabilities:
  mlKemTls: Backend-dependent (--curves)
  mlDsaSig: Backend-dependent
  x509MlDsa: Backend-dependent
  mtcSupport: Backend-dependent
verifyCommand: curl -V && curl -sS --curves X25519MLKEM768 -I https://cloudflare.com | head -n 5
versionCommand: curl --version
identifiers:
  cpe: cpe:2.3:a:haxx:curl:-
  repology: curl
distroRows:
  - target: Debian 13 / Ubuntu 26.04 / Fedora 44
    version: OpenSSL 3.5 backend
    status: default
    note:
      en: ML-KEM enabled by default
      zh: 默认启用 ML-KEM
  - target: Debian 12 / Ubuntu 24.04
    version: OpenSSL 3.0 backend
    status: unsupported
    note:
      en: Classical TLS only
      zh: 仅经典 TLS
versionRanges:
  productFamily: curl
  scheme: semver
  packages:
    - curl
    - libcurl4
    - libcurl4t64
  aliases:
    - curl
    - libcurl
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: curl inherits TLS backend (OpenSSL 3.5+, GnuTLS 3.8.9+, wolfSSL 5.7.6+).
  rules:
    - id: curl-813-conditional
      min: 8.13.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Depends on Linked TLS Backend)
    - id: curl-below-813
      maxExclusive: 8.13.0
      state: conditional
      evidenceState: unknown
      algorithms: []
      label: Conditional (Depends on Linked TLS Backend; Check curl -V)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-curl}
Ubiquitous CLI & HTTP client library; PQC TLS 1.3 support depends strictly on the linked TLS backend (`curl -V`). Supports explicit `--curves X25519MLKEM768`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Depends on TLS backend (OpenSSL 3.5 / AWS-LC / BoringSSL / NSS 3.105+)` |
| Default enabled | `Default when linked to OpenSSL 3.5+ / AWS-LC` |
| ML-KEM (TLS 1.3) | Backend-dependent (--curves) |
| ML-DSA signatures | Backend-dependent |
| X.509 / Certificates | Backend-dependent |
| Merkle Tree Certs (MTC) | Backend-dependent |

## Key caveats & gotchas

Many Linux distros ship `curl` linked to OpenSSL 3.0 or GnuTLS 3.7, causing `--curves X25519MLKEM768` to fail even when the remote server supports PQC.

## Upgrade & migration path

Check `curl -V` TLS backend; on older hosts use `updatetls scan` / `updatetls probe` for independent Go 1.27 PQC verification.

## Verification command

```bash
curl -V && curl -sS --curves X25519MLKEM768 -I https://cloudflare.com | head -n 5
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / Fedora 44 | `OpenSSL 3.5 backend` | default | ML-KEM enabled by default |
| Debian 12 / Ubuntu 24.04 | `OpenSSL 3.0 backend` | unsupported | Classical TLS only |

## Related entries

- [[openssl-3-5]] (prerequisite)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12)

Verified on Debian 13 (`CT 252`): stock `curl 8.14.1` (`libcurl/8.14.1 OpenSSL/3.5.10 nghttp3/1.8.0`) dynamically links `libssl.so.3` (OpenSSL 3.5.10), inheriting native `X25519MLKEM768` over TLS 1.3.
