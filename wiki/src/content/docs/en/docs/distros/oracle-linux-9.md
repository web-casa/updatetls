---
id: oracle-linux-9
kind: distro
status: published
topic: distros
title: Oracle Linux 9 (EL9)
description: Supported Enterprise Linux 9 distribution (Premier Support through 2032) where Oracle Linux 9.7+ introduces native ML-KEM/ML-DSA via OpenSSL 3.5 rebase under `crypto-policies` governance (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM).
summary: Supported Enterprise Linux 9 distribution (Premier Support through 2032) where Oracle Linux 9.7+ introduces native ML-KEM/ML-DSA via OpenSSL 3.5 rebase under `crypto-policies` governance (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM).
evidence: official
aliases:
  - oracle-linux-9
  - ol-9
  - ol9
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: compares-with
    target: rhel-9
  - type: related
    target: oracle-linux-8
sources:
  - src-oracle-linux-9
gotcha: Oracle Linux 9.0–9.6 (OpenSSL 3.0/3.2) do not ship native ML-KEM; native ML-KEM and ML-DSA arrive with Oracle Linux 9.7's OpenSSL 3.5 rebase and remain governed by `update-crypto-policies` and daemon config.
upgradePath: Upgrade to Oracle Linux 9.7+ (OpenSSL 3.5), inspect `update-crypto-policies --show`, and verify live handshakes with `updatetls probe`, or plan greenfield services on EL10.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 9.7 (OpenSSL 3.5 rebase)
defaultEnabledVersion: Policy-gated by crypto-policies (9.7+)
capabilities:
  mlKemTls: Native in OL 9.7+ (OpenSSL 3.5, policy-gated)
  mlDsaSig: Native in OL 9.7+ (OpenSSL 3.5)
  x509MlDsa: Policy-gated (9.7+)
  mtcSupport: Not yet verified
verifyCommand: cat /etc/oracle-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:oracle:linux:9
  repology: oracle_linux_9
dimensions:
  systemOpenSSL: capable
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Supported through 2032; Oracle Linux 9.7+ rebases OpenSSL to 3.5 for ML-KEM/ML-DSA (9.0–9.6 on OpenSSL 3.0/3.2 lack native ML-KEM)
distroRows:
  - target: OpenSSL (OL 9.7+)
    version: 3.5.x (rebase)
    status: capable
    note:
      en: Native FIPS 203 ML-KEM & ML-DSA; governed by /etc/crypto-policies
      zh: 原生 FIPS 203 ML-KEM 与 ML-DSA；受 /etc/crypto-policies 控制
  - target: OpenSSL (OL 9.0–9.6)
    version: 3.0.7 / 3.2.2
    status: unsupported
    note:
      en: Upgrade to OL 9.7+ for OpenSSL 3.5 ML-KEM
      zh: 需升级至 OL 9.7+ 获取 OpenSSL 3.5 原生 ML-KEM
  - target: Go 1.27 Static CLI
    version: Independent
    status: default
    note:
      en: Runs identically on UEK & RHCK kernels
      zh: 在 UEK 与 RHCK 内核上均可零依赖运行
generatorPreset:
  os: rhel-9
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-oracle-linux-9}
Oracle Linux 9 is supported through 2032. Starting with Oracle Linux 9.7, Oracle rebased system OpenSSL to 3.5 to add native ML-KEM and ML-DSA under `crypto-policies` governance; earlier 9.0–9.6 releases on OpenSSL 3.0/3.2 do not include native ML-KEM.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `9.7 (OpenSSL 3.5 rebase)` |
| Default enabled | `Policy-gated by crypto-policies (9.7+)` |
| ML-KEM (TLS 1.3) | Native in OL 9.7+ (OpenSSL 3.5, policy-gated) |
| ML-DSA signatures | Native in OL 9.7+ (OpenSSL 3.5) |
| X.509 / Certificates | Policy-gated (9.7+) |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

`/etc/os-release` on Oracle Linux sets `ID="ol"` (normalized by UpdateTLS to `ol-9`). On Oracle Linux 9.7+, UpdateTLS detects OpenSSL `3.5.x` directly via the canonical [[openssl-3-5]] version rule, while hosts still on 9.0–9.6 (`3.0.7`/`3.2.2`) should upgrade to 9.7+ and verify live handshakes.

## Upgrade & migration path

Upgrade OL9 hosts to Oracle Linux 9.7+, audit `update-crypto-policies --show`, and verify live TLS/SSH sockets with `updatetls probe`. Compare against [[rhel-9]] and [[rhel-10]] when planning EL10 transitions.

## Verification command

```bash
cat /etc/oracle-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OL 9.7+) | `3.5.x (rebase)` | capable | Native FIPS 203 ML-KEM & ML-DSA; governed by /etc/crypto-policies |
| OpenSSL (OL 9.0–9.6) | `3.0.7 / 3.2.2` | unsupported | Upgrade to OL 9.7+ for OpenSSL 3.5 ML-KEM |
| Go 1.27 Static CLI | `Independent` | default | Runs identically on UEK & RHCK kernels |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[rhel-9]] (compares-with)
- [[oracle-linux-8]] (related)
