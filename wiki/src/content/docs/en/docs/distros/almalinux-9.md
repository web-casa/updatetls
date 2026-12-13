---
id: almalinux-9
kind: distro
status: published
topic: distros
title: AlmaLinux 9 (EL9)
description: RHEL 9 ABI-compatible enterprise distro tracking EL9 OpenSSL/OpenSSH security backports and `crypto-policies` governance.
summary: RHEL 9 ABI-compatible enterprise distro tracking EL9 OpenSSL/OpenSSH security backports and `crypto-policies` governance.
evidence: official
aliases:
  - almalinux-9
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
  - src-almalinux-9
gotcha: Like Rocky 9, library capability does not equal active daemon negotiation under `DEFAULT` crypto-policy; always confirm live with `updatetls probe`.
upgradePath: Validate live daemons, audit `crypto-policies`, or migrate greenfield workloads to AlmaLinux 10.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 9.x (OpenSSL 3.5 backport stream)
defaultEnabledVersion: Policy-gated by crypto-policies
capabilities:
  mlKemTls: Library capable (policy-gated)
  mlDsaSig: OpenSSL 3.5 backport
  x509MlDsa: Policy-gated
  mtcSupport: Not yet verified
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:almalinux:almalinux:9
  repology: almalinux_9
dimensions:
  systemOpenSSL: capable
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: EL9.6+ backported ML-KEM into OpenSSL 3.2.2 (verify live + crypto-policies)
distroRows:
  - target: crypto-policies
    version: EL9 DEFAULT
    status: partial
    note:
      en: Controls OpenSSL & OpenSSH algorithms
      zh: 统一控制 OpenSSL 与 OpenSSH 算法列表
  - target: Go 1.27 Static CLI
    version: Independent
    status: default
    note:
      en: Zero dependency on host crypto-policies
      zh: 不受宿主机策略影响独立运行
generatorPreset:
  os: rhel-9
  service: nginx
---

## PQC readiness assessment

:::claim{level=official source=src-almalinux-9}
RHEL 9 ABI-compatible enterprise distro tracking EL9 OpenSSL/OpenSSH security backports and `crypto-policies` governance.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `9.x (OpenSSL 3.5 backport stream)` |
| Default enabled | `Policy-gated by crypto-policies` |
| ML-KEM (TLS 1.3) | Library capable (policy-gated) |
| ML-DSA signatures | OpenSSL 3.5 backport |
| X.509 / Certificates | Policy-gated |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Like Rocky 9, library capability does not equal active daemon negotiation under `DEFAULT` crypto-policy; always confirm live with `updatetls probe`.

## Upgrade & migration path

Validate live daemons, audit `crypto-policies`, or migrate greenfield workloads to AlmaLinux 10.

## Verification command

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| crypto-policies | `EL9 DEFAULT` | partial | Controls OpenSSL & OpenSSH algorithms |
| Go 1.27 Static CLI | `Independent` | default | Zero dependency on host crypto-policies |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13)

KVM verification on **AlmaLinux 9.9 (`5.14.0-741.27.1.el9_9.x86_64`, `OpenSSL 3.5.10 1 Dec 2026` + `OpenSSH 9.9p1`)**:
- The system `DEFAULT` `crypto-policy` pins OpenSSL TLS to classical groups (`opensslTlsState=classical_pinned`), keeping live `ssh://127.0.0.1:22` on classical KEX (`classical_only`).
- After `dnf update` upgraded `openssl-libs` from `3.5.9` to `3.5.10`, un-restarted daemons (`sshd`, `systemd`, `rpcbind`) continued mapping `/usr/lib64/libcrypto.so.3.5.9 (deleted)` in `/proc/<pid>/maps` — always restart TLS/SSH daemons after OpenSSL package updates before re-auditing.
