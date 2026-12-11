---
id: rocky-linux-8
kind: distro
status: published
topic: distros
title: Rocky Linux 8 (EL8)
description: Widely deployed enterprise EL8 baseline with glibc 2.28, kernel 4.18, and OpenSSL 1.1.1k. System crypto-policies do not support NIST ML-KEM.
summary: Widely deployed enterprise EL8 baseline with glibc 2.28, kernel 4.18, and OpenSSL 1.1.1k. System crypto-policies do not support NIST ML-KEM.
evidence: official
aliases:
  - rocky-linux-8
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
  - src-rocky-linux-8
gotcha: Because glibc is 2.28, tools compiled against newer Linux distros fail to launch. UpdateTLS ships a `CGO_ENABLED=0` Go 1.27 binary tested for EL8 so you can audit local containers and reverse proxies accurately.
upgradePath: Migrate long-term workloads to Rocky Linux 10 (OpenSSL 3.5), or offload public TLS to Caddy 2.10+ / Envoy built with modern BoringSSL.
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
capabilities:
  mlKemTls: Unsupported
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./el8-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:rocky:rocky_linux:8
  repology: centos_8
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: OpenSSL 1.1.1k + glibc 2.28; static Go 1.27 binaries run cleanly
distroRows:
  - target: OpenSSL
    version: 1.1.1k
    status: unsupported
    note:
      en: No FIPS 203 ML-KEM support
      zh: 无 FIPS 203 ML-KEM 支持
  - target: glibc / Kernel
    version: 2.28 / 4.18
    status: capable
    note:
      en: Runs Go 1.27 static probe cleanly
      zh: 可直接运行 Go 1.27 静态探针
generatorPreset:
  os: rhel-9
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-rocky-linux-8}
Widely deployed enterprise EL8 baseline with glibc 2.28, kernel 4.18, and OpenSSL 1.1.1k. System crypto-policies do not support NIST ML-KEM.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 1.1.1k)` |
| Default enabled | `Not supported` |
| ML-KEM (TLS 1.3) | Unsupported |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Because glibc is 2.28, tools compiled against newer Linux distros fail to launch. UpdateTLS ships a `CGO_ENABLED=0` Go 1.27 binary tested for EL8 so you can audit local containers and reverse proxies accurately.

## Upgrade & migration path

Migrate long-term workloads to Rocky Linux 10 (OpenSSL 3.5), statically compile Nginx against OpenSSL 3.5+ without touching system `libssl.so.1.1` (see [[legacy-os-custom-openssl]]), or offload public TLS to Caddy 2.10+ / OpenLiteSpeed 1.8.4+.

## Verification command

```bash
updatetls probe --target 127.0.0.1:443 --out ./el8-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | No FIPS 203 ML-KEM support |
| glibc / Kernel | `2.28 / 4.18` | capable | Runs Go 1.27 static probe cleanly |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[legacy-os-custom-openssl]] (related)
