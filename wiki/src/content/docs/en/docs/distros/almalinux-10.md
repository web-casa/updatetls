---
id: almalinux-10
kind: distro
status: published
topic: distros
title: AlmaLinux 10 (EL10)
description: EL10 enterprise platform shipping OpenSSL 3.5 and PQC-capable OpenSSH with modern `crypto-policies` defaults.
summary: EL10 enterprise platform shipping OpenSSL 3.5 and PQC-capable OpenSSH with modern `crypto-policies` defaults.
evidence: official
aliases:
  - almalinux-10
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
  - src-almalinux-10
gotcha: Legacy migrated Nginx/Apache configs or third-party RPMs built with static older OpenSSL still bypass host OpenSSL 3.5.
upgradePath: Use `updatetls probe` to verify every listening daemon and export CycloneDX 1.7 CBOM for compliance tracking.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (OpenSSL 3.5 + OpenSSH 9.9+)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: OpenSSL 3.5
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: openssl version && updatetls probe --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:almalinux:almalinux:10
  repology: almalinux_10
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Native OpenSSL 3.5 + OpenSSH 9.9 ML-KEM
distroRows:
  - target: OpenSSL
    version: 3.5.x
    status: default
    note:
      en: FIPS 203/204/205 ready
      zh: 原生支持 FIPS 203/204/205
  - target: OpenSSH
    version: 9.9p1+
    status: default
    note:
      en: mlkem768x25519-sha256 enabled
      zh: 默认启用 mlkem768x25519-sha256
generatorPreset:
  os: rhel-10
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-almalinux-10}
EL10 enterprise platform shipping OpenSSL 3.5 and PQC-capable OpenSSH with modern `crypto-policies` defaults.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `10.0` |
| Default enabled | `10.0 (OpenSSL 3.5 + OpenSSH 9.9+)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | OpenSSL 3.5 |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Legacy migrated Nginx/Apache configs or third-party RPMs built with static older OpenSSL still bypass host OpenSSL 3.5.

## Upgrade & migration path

Use `updatetls probe` to verify every listening daemon and export CycloneDX 1.7 CBOM for compliance tracking.

## Verification command

```bash
openssl version && updatetls probe --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | FIPS 203/204/205 ready |
| OpenSSH | `9.9p1+` | default | mlkem768x25519-sha256 enabled |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
