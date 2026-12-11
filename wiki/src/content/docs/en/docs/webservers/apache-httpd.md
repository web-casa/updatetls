---
id: apache-httpd
kind: webserver
status: published
topic: webservers
title: Apache HTTP Server (mod_ssl)
description: "Live-tested on OVH-PVE (Ubuntu 24.04 Apache 2.4.58): `mod_ssl` delegates TLS 1.3 groups directly to system OpenSSL. Works natively with ML-KEM on Debian 13 / Ubuntu 26.04 / RHEL 10"
summary: "Live-tested on OVH-PVE (Ubuntu 24.04 Apache 2.4.58): `mod_ssl` delegates TLS 1.3 groups directly to system OpenSSL. Works natively with ML-KEM on Debian 13 / Ubuntu 26.04 / RHEL 10 unless `SSLProtocol` or `SSLOpenSSLConfCmd Curves` restricts it."
evidence: live_tested
aliases:
  - apache-httpd
  - apache
  - apache2
  - httpd
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
  - type: related
    target: legacy-os-custom-openssl
sources:
  - src-apache-httpd
gotcha: Legacy hardening snippets often set `SSLProtocol -all +TLSv1.2` (disabling TLS 1.3 and ML-KEM completely) or `SSLOpenSSLConfCmd Curves X25519:secp384r1`.
upgradePath: Ensure `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1` (enabling TLSv1.3) and configure `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1` on OpenSSL 3.5+ hosts.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 2.4.x linked to OpenSSL 3.5+
defaultEnabledVersion: Depends on host OpenSSL & SSLOpenSSLConfCmd
capabilities:
  mlKemTls: Via OpenSSL 3.5+
  mlDsaSig: Via OpenSSL 3.5+
  x509MlDsa: Via OpenSSL 3.5+
  mtcSupport: Not yet verified
verifyCommand: apache2ctl -t && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
versionCommand: httpd -V || apache2 -V
identifiers:
  cpe: cpe:2.3:a:apache:http_server:-
  repology: apache
  packages:
    - apache2
    - httpd
distroRows:
  - target: Debian 13 / Ubuntu 26.04
    version: 2.4.6x (OpenSSL 3.5)
    status: default
    note:
      en: ML-KEM active when TLS 1.3 enabled
      zh: 开启 TLS 1.3 即生效 ML-KEM
  - target: Ubuntu 24.04 (OVH-PVE)
    version: 2.4.58 (OpenSSL 3.0.13)
    status: unsupported
    note:
      en: Verified classical-only on stock OpenSSL 3.0
      zh: 实测默认 OpenSSL 3.0 仅支持经典 TLS
generatorPreset:
  os: debian-13
  service: apache-httpd
versionRanges:
  productFamily: apache-httpd
  scheme: semver
  packages:
    - apache2
    - httpd
  aliases:
    - apache
    - apache-httpd
    - apache2
    - httpd
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: mod_ssl inherits linked OpenSSL; requires OpenSSL 3.5+ and SSLOpenSSLConfCmd Groups.
  rules:
    - id: apache-2462-conditional
      min: 2.4.62
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires OpenSSL 3.5+ & SSLOpenSSLConfCmd Groups)
    - id: apache-older
      maxExclusive: 2.4.62
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Legacy Apache HTTPD (< 2.4.62; Upgrade httpd & Linked OpenSSL 3.5+)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-apache-httpd}
Live-tested on OVH-PVE (Ubuntu 24.04 Apache 2.4.58): `mod_ssl` delegates TLS 1.3 groups directly to system OpenSSL. Works natively with ML-KEM on Debian 13 / Ubuntu 26.04 / RHEL 10 unless `SSLProtocol` or `SSLOpenSSLConfCmd Curves` restricts it.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `2.4.x linked to OpenSSL 3.5+` |
| Default enabled | `Depends on host OpenSSL & SSLOpenSSLConfCmd` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5+ |
| ML-DSA signatures | Via OpenSSL 3.5+ |
| X.509 / Certificates | Via OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Legacy hardening snippets often set `SSLProtocol -all +TLSv1.2` (disabling TLS 1.3 and ML-KEM completely) or `SSLOpenSSLConfCmd Curves X25519:secp384r1`.

## Upgrade & migration path

Ensure `SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1` (enabling TLSv1.3) and configure `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1` on OpenSSL 3.5+ hosts.

On legacy LTS hosts (AlmaLinux 8 / Rocky 8–9 / Debian 12 / Ubuntu 22.04–24.04), build OpenSSL 3.5+ with `no-shared -fPIC` under `/opt/openssl-3.5-static`, compile `httpd` under `/opt/httpd-pqc` with `--enable-ssl-staticlib-deps --enable-mods-static=ssl` (preventing `libcrypto.so.3` same-SONAME hijacking on Ubuntu 24.04/EL9), and run PHP via out-of-process `php-fpm` (see [[legacy-os-custom-openssl]]).

## Verification command

```bash
apache2ctl -t && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `2.4.6x (OpenSSL 3.5)` | default | ML-KEM active when TLS 1.3 enabled |
| Ubuntu 24.04 (OVH-PVE) | `2.4.58 (OpenSSL 3.0.13)` | unsupported | Verified classical-only on stock OpenSSL 3.0 |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)
- [[legacy-os-custom-openssl]] (related)
