---
id: rocky-linux-9
kind: distro
status: published
topic: distros
title: Rocky Linux 9 (EL9)
description: "Live-tested Rocky Linux 9 (EL9) PQC guide: backported OpenSSL 3.5.9 and OpenSSH 9.9p1 require explicit crypto-policy tuning to enable ML-KEM."
summary: "Live-tested on OVH-PVE: Rocky 9 late-2026 updates backported OpenSSL 3.5.9 and OpenSSH 9.9p1, yet the system `DEFAULT` crypto-policy still keeps live `sshd` on classical KEX unless policy/config is adjusted."
evidence: live_tested
aliases:
  - rocky-linux-9
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
sources:
  - src-rocky-linux-9
gotcha: Seeing `OpenSSL 3.5.9` on EL9 does NOT guarantee PQC negotiation — `/etc/crypto-policies/state/current` overrides system library and OpenSSH defaults.
upgradePath: Audit live endpoints with `updatetls probe`, review EL9 crypto-policy subpolicies, or plan migration to Rocky Linux 10 for out-of-box PQC.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 9.x (late-2026 OpenSSL 3.5.9 + OpenSSH 9.9p1 backport)
defaultEnabledVersion: Policy-restricted under DEFAULT crypto-policy
capabilities:
  mlKemTls: Library capable (policy-gated)
  mlDsaSig: OpenSSL 3.5 backport
  x509MlDsa: Policy-gated
  mtcSupport: Not yet verified
verifyCommand: cat /etc/crypto-policies/state/current && updatetls probe --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:rocky:rocky_linux:9
  repology: centos_9
dimensions:
  systemOpenSSL: capable
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: RHEL/Rocky 9.6+ backported ML-KEM into OpenSSL 3.2.2 (verify live + crypto-policies)
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.5.9 backport
    status: capable
    note:
      en: ML-KEM present in default provider
      zh: 默认 provider 已具备 ML-KEM
  - target: OpenSSH (OVH-PVE)
    version: 9.9p1
    status: partial
    note:
      en: DEFAULT crypto-policy keeps live sshd classical
      zh: DEFAULT 策略下实时 sshd 仍为经典协商
  - target: crypto-policies
    version: DEFAULT
    status: partial
    note:
      en: Requires explicit subpolicy or EL10 upgrade
      zh: 需自定义子策略或升级 EL10
generatorPreset:
  os: rhel-9
  service: openssh
---

## PQC readiness assessment

:::claim{level=live_tested source=src-rocky-linux-9}
Live-tested on OVH-PVE: Rocky 9 late-2026 updates backported OpenSSL 3.5.9 and OpenSSH 9.9p1, yet the system `DEFAULT` crypto-policy still keeps live `sshd` on classical KEX unless policy/config is adjusted.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `9.x (late-2026 OpenSSL 3.5.9 + OpenSSH 9.9p1 backport)` |
| Default enabled | `Policy-restricted under DEFAULT crypto-policy` |
| ML-KEM (TLS 1.3) | Library capable (policy-gated) |
| ML-DSA signatures | OpenSSL 3.5 backport |
| X.509 / Certificates | Policy-gated |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Seeing `OpenSSL 3.5.9` on EL9 does NOT guarantee PQC negotiation — `/etc/crypto-policies/state/current` overrides system library and OpenSSH defaults.

## Upgrade & migration path

Audit live endpoints with `updatetls probe`, review EL9 crypto-policy subpolicies, or plan migration to Rocky Linux 10 for out-of-box PQC.

## Verification command

```bash
cat /etc/crypto-policies/state/current && updatetls probe --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.9 backport` | capable | ML-KEM present in default provider |
| OpenSSH (OVH-PVE) | `9.9p1` | partial | DEFAULT crypto-policy keeps live sshd classical |
| crypto-policies | `DEFAULT` | partial | Requires explicit subpolicy or EL10 upgrade |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13)

Multi-stack KVM verification on **Rocky Linux 9.9 (`5.14.0-741.22.1.el9_9.x86_64`, `OpenSSL 3.5.10 1 Dec 2026` + `OpenSSH 9.9p1`)**:
- **System-policy-bound daemons all downgraded to classical**: even though `httpd`, `mariadbd 10.5.29`, `valkey-server 8.1.12`, and `sshd` dynamically mapped `libssl.so.3.5.10`, the `DEFAULT` `crypto-policy` forced `https://127.0.0.1:443`, `mysql://127.0.0.1:3306`, `rediss://127.0.0.1:6380`, and `ssh://127.0.0.1:22` to negotiate classical **`X25519`** / classical SSH KEX (`classical_only`).
- **Static OpenSSL 3.5 & standalone Go bypassed system policy**: on the exact same VM, source-compiled `nginx/1.28.0 --with-openssl=openssl-3.5.0` (`8443`) and prebuilt `caddy 2.11.9` (Go 1.26.4, `9443`) both negotiated **`X25519MLKEM768`** live (`observed_live`).
