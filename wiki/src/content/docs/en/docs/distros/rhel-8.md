---
id: rhel-8
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 8 (RHEL 8)
description: Maintenance-support Enterprise Linux 8 baseline (through May 2029) shipping OpenSSL 1.1.1k, OpenSSH 8.0p1, and glibc 2.28 without native FIPS 203 ML-KEM.
summary: Maintenance-support Enterprise Linux 8 baseline (through May 2029) shipping OpenSSL 1.1.1k, OpenSSH 8.0p1, and glibc 2.28 without native FIPS 203 ML-KEM.
evidence: official
aliases:
  - rhel-8
  - rhel8
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: rhel-9
  - type: related
    target: rhel-10
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-rhel-8
gotcha: RHEL 8 remains in Maintenance Support until May 2029, but `crypto-policies` and system OpenSSL 1.1.1k cannot enable NIST ML-KEM. Only self-contained Go 1.24+/Rustls apps or external reverse proxies can negotiate PQC on EL8 hosts.
upgradePath: Plan in-place Leapp or fresh migration to RHEL 10 (native OpenSSL 3.5), or terminate public HTTPS at an edge proxy while auditing EL8 hosts with UpdateTLS's static Go 1.27 binary.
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
verifyCommand: update-crypto-policies --show && updatetls probe --target 127.0.0.1:443 --out ./rhel8-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:redhat:enterprise_linux:8
  repology: centos_8
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: Maintenance Support through 2029-05; OpenSSL 1.1.1k + glibc 2.28 (no native ML-KEM)
distroRows:
  - target: OpenSSL
    version: 1.1.1k
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM support
      zh: 无原生 FIPS 203 ML-KEM 支持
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
      en: Runs without glibc upgrade on EL8
      zh: 无需升级 glibc 即可在 EL8 独立运行
generatorPreset:
  os: rhel-9
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-rhel-8}
Red Hat Enterprise Linux 8 remains in Maintenance Support until May 2029, shipping OpenSSL 1.1.1k and OpenSSH 8.0p1 with no native FIPS 203/204 post-quantum algorithms.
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

RHEL 8's `update-crypto-policies` governs OpenSSL 1.1.1k, GnuTLS, and OpenSSH 8.0p1, none of which carry ML-KEM support. Do not assume that compliance patching on EL8 introduces post-quantum key exchange.

## Upgrade & migration path

Move target workloads directly to [[rhel-10]] for native [[openssl-3-5]] and [[openssh]] 9.9+/10 PQC support, or stage through [[rhel-9]] while placing [[caddy]] / [[envoy]] at the public TLS boundary.

## Verification command

```bash
update-crypto-policies --show && updatetls probe --target 127.0.0.1:443 --out ./rhel8-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | No native FIPS 203 ML-KEM support |
| OpenSSH | `8.0p1` | unsupported | Classical SSH KEX only |
| Go 1.27 Static CLI | `Independent` | default | Runs without glibc upgrade on EL8 |

## Related entries

- [[openssl-3-5]] (related)
- [[rhel-9]] (related)
- [[rhel-10]] (related)
- [[rocky-linux-8]] (compares-with)
