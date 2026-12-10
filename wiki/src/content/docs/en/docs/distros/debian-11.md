---
id: debian-11
kind: distro
status: published
topic: distros
title: Debian 11 (Bullseye LTS)
description: Legacy LTS running OpenSSL 1.1.1w and glibc 2.31 (kernel 5.10). Stock daemons have zero post-quantum capability, though static Go 1.27 binaries run cleanly.
summary: Legacy LTS running OpenSSL 1.1.1w and glibc 2.31 (kernel 5.10). Stock daemons have zero post-quantum capability, though static Go 1.27 binaries run cleanly.
evidence: official
aliases:
  - debian-11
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
  - src-debian-11
gotcha: Many modern Rust `gnu` binaries crash on Bullseye with `GLIBC_2.34 not found`. Always use `CGO_ENABLED=0` Go or `musl` static tools.
upgradePath: Plan OS lifecycle migration to Debian 13, or terminate public TLS on a modern edge/Caddy 2.10+ layer.
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 1.1.1w)
defaultEnabledVersion: Not supported
capabilities:
  mlKemTls: Unsupported
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --out ./bullseye-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:debian:debian_linux:11
  repology: debian_11
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: OpenSSL 1.1.1w + glibc 2.31; static CGO_ENABLED=0 Go binaries run cleanly
distroRows:
  - target: OpenSSL
    version: 1.1.1w
    status: unsupported
    note:
      en: Upstream EOL 1.1.1 branch
      zh: 上游已 EOL 的 1.1.1 分支
  - target: glibc / Kernel
    version: 2.31 / 5.10
    status: capable
    note:
      en: Compatible with Go 1.27 static probe
      zh: 兼容 Go 1.27 静态单二进制探针
generatorPreset:
  os: debian-12
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-debian-11}
Legacy LTS running OpenSSL 1.1.1w and glibc 2.31 (kernel 5.10). Stock daemons have zero post-quantum capability, though static Go 1.27 binaries run cleanly.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 1.1.1w)` |
| Default enabled | `Not supported` |
| ML-KEM (TLS 1.3) | Unsupported |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Many modern Rust `gnu` binaries crash on Bullseye with `GLIBC_2.34 not found`. Always use `CGO_ENABLED=0` Go or `musl` static tools.

## Upgrade & migration path

Plan OS lifecycle migration to Debian 13, or terminate public TLS on a modern edge/Caddy 2.10+ layer.

## Verification command

```bash
updatetls probe --out ./bullseye-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1w` | unsupported | Upstream EOL 1.1.1 branch |
| glibc / Kernel | `2.31 / 5.10` | capable | Compatible with Go 1.27 static probe |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
