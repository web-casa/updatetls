---
id: rhel-10
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 10 (RHEL 10)
description: Enterprise Linux 10 generation integrating OpenSSL 3.5 and OpenSSH 9.9+/10 with centralized `update-crypto-policies` governance.
summary: Enterprise Linux 10 generation integrating OpenSSL 3.5 and OpenSSH 9.9+/10 with centralized `update-crypto-policies` governance.
evidence: official
aliases:
  - rhel-10
lastReviewed: 2026-12-06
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
  - src-rhel-10
gotcha: Enabling strict `FIPS` crypto-policy may alter hybrid group availability depending on minor point release FIPS validation status.
upgradePath: Inspect `update-crypto-policies --show` and verify live TLS endpoints directly with `updatetls probe`.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (crypto-policies)
capabilities:
  mlKemTls: Default (via crypto-policies)
  mlDsaSig: OpenSSL 3.5
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: update-crypto-policies --show && openssl list -kem-algorithms | grep -i ML-KEM
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:redhat:enterprise_linux:10
  repology: centos_10
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Native OpenSSL 3.5 + crypto-policies ML-KEM enabled
distroRows:
  - target: OpenSSL
    version: 3.5.x
    status: default
    note:
      en: Governed by /etc/crypto-policies
      zh: 受 /etc/crypto-policies 统一控制
  - target: OpenSSH
    version: 9.9p1+
    status: default
    note:
      en: ML-KEM-768 KEX supported
      zh: 支持 ML-KEM-768 密钥交换
generatorPreset:
  os: rhel-10
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-rhel-10}
Enterprise Linux 10 generation integrating OpenSSL 3.5 and OpenSSH 9.9+/10 with centralized `update-crypto-policies` governance.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `10.0` |
| Default enabled | `10.0 (crypto-policies)` |
| ML-KEM (TLS 1.3) | Default (via crypto-policies) |
| ML-DSA signatures | OpenSSL 3.5 |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Enabling strict `FIPS` crypto-policy may alter hybrid group availability depending on minor point release FIPS validation status.

## Upgrade & migration path

Inspect `update-crypto-policies --show` and verify live TLS endpoints directly with `updatetls probe`.

## Verification command

```bash
update-crypto-policies --show && openssl list -kem-algorithms | grep -i ML-KEM
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | Governed by /etc/crypto-policies |
| OpenSSH | `9.9p1+` | default | ML-KEM-768 KEX supported |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
