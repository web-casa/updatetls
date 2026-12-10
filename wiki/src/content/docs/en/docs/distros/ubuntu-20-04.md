---
id: ubuntu-20-04
kind: distro
status: published
topic: distros
title: Ubuntu 20.04 LTS (Focal)
description: Legacy Ubuntu LTS (ESM phase) shipping OpenSSL 1.1.1f and glibc 2.31. Stock packages cannot negotiate PQC TLS or SSH.
summary: Legacy Ubuntu LTS (ESM phase) shipping OpenSSL 1.1.1f and glibc 2.31. Stock packages cannot negotiate PQC TLS or SSH.
evidence: official
aliases:
  - ubuntu-20-04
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
  - src-ubuntu-20-04
gotcha: Even if Cloudflare sits in front of an Ubuntu 20.04 origin and shows X25519MLKEM768 externally, the CDN-to-origin leg remains classical TLS.
upgradePath: Plan migration to Ubuntu 26.04 LTS (OpenSSL 3.5 + OpenSSH 10.2), or front port 443 with Caddy 2.10+.
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 1.1.1f)
defaultEnabledVersion: Not supported
capabilities:
  mlKemTls: Unsupported
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./focal-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:canonical:ubuntu_linux:20.04
  repology: ubuntu_20_04
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: Legacy OpenSSL 1.1.1f; requires static Go/Caddy front-end or OS upgrade
distroRows:
  - target: OpenSSL
    version: 1.1.1f
    status: unsupported
    note:
      en: Standard support ended; ESM only
      zh: 常规支持已结束，无 ML-KEM
  - target: OpenSSH
    version: 8.2p1
    status: unsupported
    note:
      en: Classical KEX only
      zh: 仅古典密钥交换
generatorPreset:
  os: ubuntu-2404
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-ubuntu-20-04}
Legacy Ubuntu LTS (ESM phase) shipping OpenSSL 1.1.1f and glibc 2.31. Stock packages cannot negotiate PQC TLS or SSH.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 1.1.1f)` |
| Default enabled | `Not supported` |
| ML-KEM (TLS 1.3) | Unsupported |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Even if Cloudflare sits in front of an Ubuntu 20.04 origin and shows X25519MLKEM768 externally, the CDN-to-origin leg remains classical TLS.

## Upgrade & migration path

Plan migration to Ubuntu 26.04 LTS (OpenSSL 3.5 + OpenSSH 10.2), or front port 443 with Caddy 2.10+.

## Verification command

```bash
updatetls probe --target 127.0.0.1:443 --out ./focal-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1f` | unsupported | Standard support ended; ESM only |
| OpenSSH | `8.2p1` | unsupported | Classical KEX only |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
