---
id: rocky-linux-10
kind: distro
status: published
topic: distros
title: Rocky Linux 10 (EL10)
description: "Live-tested on OVH-PVE: Rocky Linux 10 ships OpenSSL 3.5 and OpenSSH advertising `mlkem768x25519-sha256` out of the box under the `DEFAULT` crypto-policy."
summary: "Live-tested on OVH-PVE: Rocky Linux 10 ships OpenSSL 3.5 and OpenSSH advertising `mlkem768x25519-sha256` out of the box under the `DEFAULT` crypto-policy."
evidence: live_tested
aliases:
  - rocky-linux-10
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
  - src-rocky-linux-10
gotcha: Switching `update-crypto-policies --set LEGACY` or pinning legacy Nginx `ssl_ecdh_curve` silently disables PQC on system-linked daemons while leaving Go binaries unaffected.
upgradePath: Keep `DEFAULT` or `FUTURE` policy, remove legacy curve pins, and verify cross-host TLS & SSH handshakes via `updatetls probe`.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (OpenSSL 3.5 + OpenSSH 9.9+ DEFAULT)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: OpenSSL 3.5
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:rocky:rocky_linux:10
  repology: centos_10
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: Native OpenSSL 3.5 + OpenSSH 9.9 ML-KEM
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.5.x
    status: default
    note:
      en: ML-KEM & ML-DSA enabled in default provider
      zh: 默认 provider 启用 ML-KEM 与 ML-DSA
  - target: OpenSSH (OVH-PVE)
    version: 9.9p1+
    status: default
    note:
      en: Live KEXINIT advertises mlkem768x25519-sha256
      zh: 实时 KEXINIT 默认广播 mlkem768x25519-sha256
generatorPreset:
  os: rhel-10
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-rocky-linux-10}
Live-tested on OVH-PVE: Rocky Linux 10 ships OpenSSL 3.5 and OpenSSH advertising `mlkem768x25519-sha256` out of the box under the `DEFAULT` crypto-policy.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `10.0` |
| Default enabled | `10.0 (OpenSSL 3.5 + OpenSSH 9.9+ DEFAULT)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | OpenSSL 3.5 |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Switching `update-crypto-policies --set LEGACY` or pinning legacy Nginx `ssl_ecdh_curve` silently disables PQC on system-linked daemons while leaving Go binaries unaffected.

## Upgrade & migration path

Keep `DEFAULT` or `FUTURE` policy, remove legacy curve pins, and verify cross-host TLS & SSH handshakes via `updatetls probe`.

## Verification command

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.x` | default | ML-KEM & ML-DSA enabled in default provider |
| OpenSSH (OVH-PVE) | `9.9p1+` | default | Live KEXINIT advertises mlkem768x25519-sha256 |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
