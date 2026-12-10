---
id: rhel-9
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 9 (RHEL 9)
description: Mainstream Enterprise Linux 9 stream (supported through May 2032) where RHEL 9.7+ rebases system OpenSSL to 3.5 for native ML-KEM/ML-DSA, gated by `update-crypto-policies` (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM).
summary: Mainstream Enterprise Linux 9 stream (supported through May 2032) where RHEL 9.7+ rebases system OpenSSL to 3.5 for native ML-KEM/ML-DSA, gated by `update-crypto-policies` (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM).
evidence: official
aliases:
  - rhel-9
  - rhel9
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: rhel-10
  - type: related
    target: openssh
  - type: compares-with
    target: rocky-linux-9
  - type: compares-with
    target: almalinux-9
sources:
  - src-rhel-9
gotcha: RHEL 9.0–9.6 (OpenSSL 3.0/3.2) do not ship native FIPS 203 ML-KEM; ML-KEM and ML-DSA arrive with the OpenSSL 3.5 rebase in RHEL 9.7+, and active daemon negotiation still depends on `update-crypto-policies` and daemon config.
upgradePath: Upgrade EL9 hosts to RHEL 9.7+ (OpenSSL 3.5), audit `update-crypto-policies --show`, and verify live handshakes with `updatetls probe`; deploy greenfield PQC-first workloads on RHEL 10.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 9.7 (OpenSSL 3.5 rebase)
defaultEnabledVersion: Policy-gated by crypto-policies (9.7+)
capabilities:
  mlKemTls: Native in RHEL 9.7+ (OpenSSL 3.5, policy-gated)
  mlDsaSig: Native in RHEL 9.7+ (OpenSSL 3.5)
  x509MlDsa: Policy-gated (9.7+)
  mtcSupport: Not yet verified
verifyCommand: cat /etc/redhat-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:redhat:enterprise_linux:9
  repology: centos_9
dimensions:
  systemOpenSSL: capable
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Supported through 2032-05; RHEL 9.7+ rebases OpenSSL to 3.5 for ML-KEM/ML-DSA (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM)
distroRows:
  - target: OpenSSL (RHEL 9.7+)
    version: 3.5.x (rebase)
    status: capable
    note:
      en: Native FIPS 203 ML-KEM & ML-DSA; governed by crypto-policies
      zh: 原生 FIPS 203 ML-KEM 与 ML-DSA；受 crypto-policies 策略管控
  - target: OpenSSL (RHEL 9.0–9.6)
    version: 3.0.7 / 3.2.2
    status: unsupported
    note:
      en: Upgrade to RHEL 9.7+ for OpenSSL 3.5 ML-KEM
      zh: 需升级至 RHEL 9.7+ 获取 OpenSSL 3.5 原生 ML-KEM
  - target: OpenSSH (EL9)
    version: 8.7p1 (downstream patches)
    status: partial
    note:
      en: Verify live KEXINIT via updatetls probe
      zh: 需用 updatetls probe 实测 KEXINIT 协商算法
generatorPreset:
  os: rhel-9
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-rhel-9}
Red Hat Enterprise Linux 9 is supported through May 2032. Native ML-KEM and ML-DSA support enters the system library with the OpenSSL 3.5 rebase in RHEL 9.7 (subject to `update-crypto-policies` and daemon configuration); earlier 9.0–9.6 point releases on OpenSSL 3.0/3.2 do not provide native ML-KEM.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `9.7 (OpenSSL 3.5 rebase)` |
| Default enabled | `Policy-gated by crypto-policies (9.7+)` |
| ML-KEM (TLS 1.3) | Native in RHEL 9.7+ (OpenSSL 3.5, policy-gated) |
| ML-DSA signatures | Native in RHEL 9.7+ (OpenSSL 3.5) |
| X.509 / Certificates | Policy-gated (9.7+) |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Point release matters on EL9: hosts pinned to EUS 9.4 or 9.6 remain on OpenSSL 3.0/3.2 without native ML-KEM. Even after upgrading to RHEL 9.7+ (OpenSSL 3.5), `DEFAULT` or `FIPS` `crypto-policies` and explicit Nginx/Apache curve directives still control live negotiation.

## Upgrade & migration path

Upgrade EL9 servers to RHEL 9.7+ (carrying [[openssl-3-5]]), inspect `update-crypto-policies --show`, and confirm live sockets with `updatetls probe --target`. For clean native PQC defaults across both OpenSSL and [[openssh]] 9.9+/10, prefer [[rhel-10]] for new deployments.

## Verification command

```bash
cat /etc/redhat-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (RHEL 9.7+) | `3.5.x (rebase)` | capable | Native FIPS 203 ML-KEM & ML-DSA; governed by crypto-policies |
| OpenSSL (RHEL 9.0–9.6) | `3.0.7 / 3.2.2` | unsupported | Upgrade to RHEL 9.7+ for OpenSSL 3.5 ML-KEM |
| OpenSSH (EL9) | `8.7p1 (downstream patches)` | partial | Verify live KEXINIT via updatetls probe |

## Related entries

- [[openssl-3-5]] (related)
- [[rhel-10]] (related)
- [[openssh]] (related)
- [[rocky-linux-9]] (compares-with)
- [[almalinux-9]] (compares-with)
