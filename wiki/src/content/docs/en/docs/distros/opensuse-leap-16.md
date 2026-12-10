---
id: opensuse-leap-16
kind: distro
status: published
topic: distros
title: openSUSE Leap 16.0
description: "Live-tested on OVH-PVE: openSUSE Leap 16.0 ships OpenSSL 3.5.0 (ML-KEM capable), yet under its default `crypto-policies=DEFAULT`, stock Nginx 1.27.2 and `sshd` still negotiated cla"
summary: "Live-tested on OVH-PVE: openSUSE Leap 16.0 ships OpenSSL 3.5.0 (ML-KEM capable), yet under its default `crypto-policies=DEFAULT`, stock Nginx 1.27.2 and `sshd` still negotiated classical X25519/KEX out of the box!"
evidence: live_tested
aliases:
  - opensuse-leap-16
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
  - src-opensuse-leap-16
gotcha: "Two verified SUSE traps: (1) OpenSSL 3.5.0 presence does NOT mean Nginx/sshd negotiate ML-KEM under Leap 16 DEFAULT policy; (2) Leap 16 uses usr-merge `/usr/etc/ssh/sshd_config` (no `/etc/ssh/sshd_config` by default) with admin overrides in `/etc/ssh/sshd_config.d/*.conf`."
upgradePath: Explicitly configure `ssl_ecdh_curve X25519MLKEM768:X25519;` in Nginx, add `/etc/ssh/sshd_config.d/00-pqc.conf` or adjust crypto-policies, and verify live via `updatetls probe`.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 16.0 (OpenSSL 3.5.0)
defaultEnabledVersion: Policy-restricted under DEFAULT (verified classical out of box)
capabilities:
  mlKemTls: Capable (DEFAULT policy classical)
  mlDsaSig: OpenSSL 3.5.0
  x509MlDsa: OpenSSL 3.5.0
  mtcSupport: Not yet verified
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:opensuse:leap:16.0
  repology: opensuse_leap_16_0
dimensions:
  systemOpenSSL: capable
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: OpenSSL 3.5 / OpenSSH 10.x depending on patch level
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.5.0
    status: capable
    note:
      en: ML-KEM present in provider, gated by policy
      zh: Provider 支持 ML-KEM，但受策略限制
  - target: Nginx (OVH-PVE)
    version: 1.27.2
    status: partial
    note:
      en: Negotiated X25519 under stock DEFAULT policy
      zh: 默认策略下实测协商经典 X25519
  - target: OpenSSH (OVH-PVE)
    version: /usr/etc/ssh
    status: partial
    note:
      en: Usr-merge config layout; UpdateTLS v2.0.3+ supported
      zh: Usr-merge 目录布局，UpdateTLS v2.0.3+ 已原生适配
generatorPreset:
  os: opensuse-16
  service: nginx
---

## PQC readiness assessment

:::claim{level=live_tested source=src-opensuse-leap-16}
Live-tested on OVH-PVE: openSUSE Leap 16.0 ships OpenSSL 3.5.0 (ML-KEM capable), yet under its default `crypto-policies=DEFAULT`, stock Nginx 1.27.2 and `sshd` still negotiated classical X25519/KEX out of the box!
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `16.0 (OpenSSL 3.5.0)` |
| Default enabled | `Policy-restricted under DEFAULT (verified classical out of box)` |
| ML-KEM (TLS 1.3) | Capable (DEFAULT policy classical) |
| ML-DSA signatures | OpenSSL 3.5.0 |
| X.509 / Certificates | OpenSSL 3.5.0 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Two verified SUSE traps: (1) OpenSSL 3.5.0 presence does NOT mean Nginx/sshd negotiate ML-KEM under Leap 16 DEFAULT policy; (2) Leap 16 uses usr-merge `/usr/etc/ssh/sshd_config` (no `/etc/ssh/sshd_config` by default) with admin overrides in `/etc/ssh/sshd_config.d/*.conf`.

## Upgrade & migration path

Explicitly configure `ssl_ecdh_curve X25519MLKEM768:X25519;` in Nginx, add `/etc/ssh/sshd_config.d/00-pqc.conf` or adjust crypto-policies, and verify live via `updatetls probe`.

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.0` | capable | ML-KEM present in provider, gated by policy |
| Nginx (OVH-PVE) | `1.27.2` | partial | Negotiated X25519 under stock DEFAULT policy |
| OpenSSH (OVH-PVE) | `/usr/etc/ssh` | partial | Usr-merge config layout; UpdateTLS v2.0.3+ supported |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
