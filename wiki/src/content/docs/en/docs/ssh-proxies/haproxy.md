---
id: haproxy
kind: ssh-proxy
status: published
topic: ssh-proxies
title: HAProxy
description: High-performance L4/L7 load balancer supporting hybrid ML-KEM when linked against OpenSSL 3.5 or AWS-LC.
summary: High-performance L4/L7 load balancer supporting hybrid ML-KEM when linked against OpenSSL 3.5 or AWS-LC.
evidence: live_tested
aliases:
  - haproxy
  - haproxy-awslc
lastReviewed: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: legacy-os-custom-openssl
sources:
  - src-haproxy
gotcha: Setting `ssl-default-bind-curves X25519MLKEM768` on an OpenSSL 3.0 build fails `haproxy -c` config check.
upgradePath: Check `haproxy -vv` TLS backend first, configure curves with classical tail, and validate via `haproxy -c -f /etc/haproxy/haproxy.cfg`.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 3.1+ (OpenSSL 3.5 or AWS-LC)
defaultEnabledVersion: 3.2 LTS (depends on TLS backend)
capabilities:
  mlKemTls: Via OpenSSL 3.5 / AWS-LC
  mlDsaSig: Via TLS backend
  x509MlDsa: Via TLS backend
  mtcSupport: Not yet verified
verifyCommand: haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version|OpenSSL" && haproxy -c -f /etc/haproxy/haproxy.cfg
versionCommand: haproxy -vv
identifiers:
  cpe: cpe:2.3:a:haproxy:haproxy:-
  repology: haproxy
  packages:
    - haproxy
    - haproxy-awslc
distroRows:
  - target: Debian 13 / RHEL 10
    version: 3.0+ / OpenSSL 3.5
    status: default
    note:
      en: Inherits OpenSSL 3.5 hybrid groups
      zh: 继承 OpenSSL 3.5 混合组
  - target: Ubuntu 24.04
    version: 2.8.5 / OpenSSL 3.0
    status: unsupported
    note:
      en: Needs OpenSSL 3.5 / AWS-LC build
      zh: 需 OpenSSL 3.5 或 AWS-LC 构建
generatorPreset:
  os: debian-13
  service: haproxy
versionRanges:
  productFamily: haproxy
  scheme: semver
  packages:
    - haproxy
    - haproxy-awslc
  aliases:
    - haproxy
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Requires OpenSSL 3.5+ or AWS-LC build with ssl-default-bind-curves.
  rules:
    - id: haproxy-awslc-32-capable
      min: 3.2.0
      packageMatch:
        - haproxy-awslc
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (Official haproxy-awslc Bundled AWS-LC; Verify Bind Curve Config)
    - id: haproxy-31-conditional
      min: 3.1.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires Linked OpenSSL 3.5+/AWS-LC & Curve Config)
    - id: haproxy-below-31
      maxExclusive: 3.1.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older HAProxy (< 3.1; Upgrade HAProxy & Linked TLS Library)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-haproxy}
High-performance L4/L7 load balancer supporting hybrid ML-KEM when linked against OpenSSL 3.5 or AWS-LC.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.1+ (OpenSSL 3.5 or AWS-LC)` |
| Default enabled | `3.2 LTS (depends on TLS backend)` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5 / AWS-LC |
| ML-DSA signatures | Via TLS backend |
| X.509 / Certificates | Via TLS backend |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Setting `ssl-default-bind-curves X25519MLKEM768` on an OpenSSL 3.0 build fails `haproxy -c` config check.

## Upgrade & migration path

Check `haproxy -vv` TLS backend first, configure curves with classical tail, and validate via `haproxy -c -f /etc/haproxy/haproxy.cfg`. On legacy hosts (EL8 / Debian 12 / Ubuntu 24.04), compile HAProxy against `/opt/openssl-3.5` or [[aws-lc]] using `SSL_INC`, `SSL_LIB`, and `ADDLIB="-Wl,-rpath,..."` (see [[legacy-os-custom-openssl]]).

## Verification command

```bash
haproxy -vv | grep -E "OpenSSL|AWS-LC" && haproxy -c -f /etc/haproxy/haproxy.cfg
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / RHEL 10 | `3.0+ / OpenSSL 3.5` | default | Inherits OpenSSL 3.5 hybrid groups |
| Ubuntu 24.04 | `2.8.5 / OpenSSL 3.0` | unsupported | Needs OpenSSL 3.5 / AWS-LC build |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[legacy-os-custom-openssl]] (related)
