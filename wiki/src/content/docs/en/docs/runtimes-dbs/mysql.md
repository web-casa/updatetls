---
id: mysql
kind: runtime-db
status: published
topic: runtimes-dbs
title: MySQL 8.4 / 9.x
description: MySQL TLS 1.3 key exchange depends entirely on whether the `mysqld` binary links system OpenSSL 3.5+ or ships an older bundled OpenSSL 3.0 shared library.
summary: MySQL TLS 1.3 key exchange depends entirely on whether the `mysqld` binary links system OpenSSL 3.5+ or ships an older bundled OpenSSL 3.0 shared library.
evidence: official
aliases:
  - mysql
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-mysql
gotcha: Official Oracle MySQL binary tarballs/RPMs frequently bundle OpenSSL 3.0 even when installed on Debian 13 / RHEL 10! Check `ldd $(which mysqld)` instead of trusting host `openssl version`.
upgradePath: Verify `tls_version = TLSv1.3`, inspect `ldd $(which mysqld)`, and front non-PQC MySQL instances with a local PQC TLS proxy or upgrade to an OpenSSL 3.5-linked build.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 8.4 / 9.x linked to OpenSSL 3.5+
defaultEnabledVersion: Depends on OS/bundled OpenSSL
capabilities:
  mlKemTls: Via OpenSSL 3.5+ linkage
  mlDsaSig: Via OpenSSL 3.5+
  x509MlDsa: Via OpenSSL 3.5+
  mtcSupport: N/A
verifyCommand: ldd "$(which mysqld)" | grep -E "ssl|crypto"
versionCommand: mysqld --version
identifiers:
  cpe: cpe:2.3:a:oracle:mysql:-
  repology: mysql
distroRows:
  - target: Distro-packaged (OpenSSL 3.5)
    version: 8.4+ / 9.x
    status: capable
    note:
      en: Inherits system OpenSSL 3.5 groups
      zh: 继承系统 OpenSSL 3.5 曲线组
  - target: Bundled OpenSSL 3.0 Tarball
    version: 8.0 / 8.4
    status: unsupported
    note:
      en: Classical TLS 1.3 only
      zh: 仅经典 TLS 1.3
versionRanges:
  productFamily: mysql
  scheme: semver
  packages:
    - mysql-server
    - mysql-community-server
  aliases:
    - mysql
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Requires OpenSSL 3.5+ linkage and TLS 1.3.
  rules:
    - id: mysql-93-conditional
      min: 9.3.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires OpenSSL 3.5+ Build)
    - id: mysql-below-93
      maxExclusive: 9.3.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older MySQL (< 9.3; Usually Bundled OpenSSL 3.0)
---

## PQC readiness assessment

:::claim{level=official source=src-mysql}
MySQL TLS 1.3 key exchange depends entirely on whether the `mysqld` binary links system OpenSSL 3.5+ or ships an older bundled OpenSSL 3.0 shared library.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `8.4 / 9.x linked to OpenSSL 3.5+` |
| Default enabled | `Depends on OS/bundled OpenSSL` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5+ linkage |
| ML-DSA signatures | Via OpenSSL 3.5+ |
| X.509 / Certificates | Via OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | N/A |

## Key caveats & gotchas

Official Oracle MySQL binary tarballs/RPMs frequently bundle OpenSSL 3.0 even when installed on Debian 13 / RHEL 10! Check `ldd $(which mysqld)` instead of trusting host `openssl version`.

## Upgrade & migration path

Verify `tls_version = TLSv1.3`, inspect `ldd $(which mysqld)`, and front non-PQC MySQL instances with a local PQC TLS proxy or upgrade to an OpenSSL 3.5-linked build.

## Verification command

```bash
ldd "$(which mysqld)" | grep -E "ssl|crypto"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Distro-packaged (OpenSSL 3.5) | `8.4+ / 9.x` | capable | Inherits system OpenSSL 3.5 groups |
| Bundled OpenSSL 3.0 Tarball | `8.0 / 8.4` | unsupported | Classical TLS 1.3 only |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)
