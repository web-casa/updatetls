---
id: oracle-linux-8
kind: distro
status: published
topic: distros
title: Oracle Linux 8 (EL8)
description: Supported Enterprise Linux 8 baseline (Premier/Extended Support through 2029+) shipping OpenSSL 1.1.1k, OpenSSH 8.0p1, and glibc 2.28 without native NIST ML-KEM.
summary: Supported Enterprise Linux 8 baseline (Premier/Extended Support through 2029+) shipping OpenSSL 1.1.1k, OpenSSH 8.0p1, and glibc 2.28 without native NIST ML-KEM.
evidence: official
aliases:
  - oracle-linux-8
  - ol-8
  - ol8
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: oracle-linux-9
  - type: compares-with
    target: rhel-8
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-oracle-linux-8
gotcha: Oracle Linux 8 remains supported through 2029, but stock OpenSSL 1.1.1k and OpenSSH 8.0p1 cannot negotiate FIPS 203 ML-KEM regardless of UEK kernel updates.
upgradePath: Plan migration to Oracle Linux 9 / EL10, or terminate external HTTPS at an edge proxy (Caddy 2.10+ / Envoy) while running UpdateTLS's static Go 1.27 probe locally on OL8 hosts.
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
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./ol8-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:oracle:linux:8
  repology: oracle_linux_8
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: Supported through 2029; OpenSSL 1.1.1k + glibc 2.28 (static Go 1.27 binaries run cleanly)
distroRows:
  - target: OpenSSL
    version: 1.1.1k
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM or ML-DSA support
      zh: 无原生 FIPS 203 ML-KEM 或 ML-DSA 支持
  - target: OpenSSH
    version: 8.0p1
    status: unsupported
    note:
      en: Classical SSH KEX only
      zh: 仅传统 SSH 密钥交换
  - target: Go 1.27 Static CLI
    version: Independent
    status: default
    note:
      en: Runs without glibc upgrade on UEK/RHCK
      zh: 无需升级 glibc 即可在 UEK/RHCK 独立运行
generatorPreset:
  os: rhel-9
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-oracle-linux-8}
Oracle Linux 8 remains in active enterprise support through 2029, but its EL8 userspace ships OpenSSL 1.1.1k and OpenSSH 8.0p1 with no native NIST ML-KEM support.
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

Upgrading to newer Unbreakable Enterprise Kernel (UEK) releases does not add TLS 1.3 ML-KEM to userspace daemons linked against OpenSSL 1.1.1k.

## Upgrade & migration path

Plan migration toward [[oracle-linux-9]] or EL10 ([[rhel-10]]). During transition, place a PQC-capable edge proxy ([[caddy]] / [[envoy]]) in front of OL8 services and run UpdateTLS's static `CGO_ENABLED=0` binary to inventory exposed TLS endpoints.

## Verification command

```bash
updatetls probe --target 127.0.0.1:443 --out ./ol8-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | No native FIPS 203 ML-KEM or ML-DSA support |
| OpenSSH | `8.0p1` | unsupported | Classical SSH KEX only |
| Go 1.27 Static CLI | `Independent` | default | Runs without glibc upgrade on UEK/RHCK |

## Related entries

- [[openssl-3-5]] (related)
- [[oracle-linux-9]] (related)
- [[rhel-8]] (compares-with)
- [[rocky-linux-8]] (compares-with)
