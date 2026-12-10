---
id: openssh
kind: ssh-proxy
status: published
topic: ssh-proxies
title: OpenSSH
description: OpenSSH 10.0 made NIST ML-KEM-768 hybrid key exchange (`mlkem768x25519-sha256`) the default for SSH session confidentiality.
summary: OpenSSH 10.0 made NIST ML-KEM-768 hybrid key exchange (`mlkem768x25519-sha256`) the default for SSH session confidentiality.
evidence: live_tested
aliases:
  - openssh
  - sshd
  - ssh
  - openssh-server
lastReviewed: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: debian-13
  - type: related
    target: ubuntu-24-04
sources:
  - src-openssh
gotcha: 1) `ssh -Q kex` checks client capability, NOT `sshd` server runtime config; 2) CIS/Ansible hardening rules often pin `KexAlgorithms curve25519-sha256`, silently disabling ML-KEM. Keep an open admin session before reloading sshd!
upgradePath: Check effective server config via `sudo sshd -T | grep -i kexalgorithms`, test syntax with `sudo sshd -t`, and keep an active session open.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: "9.9"
defaultEnabledVersion: 10.0 (mlkem768x25519-sha256 default)
capabilities:
  mlKemTls: "SSH KEX: mlkem768x25519-sha256"
  mlDsaSig: Pending IETF PQ host keys
  x509MlDsa: N/A
  mtcSupport: N/A
verifyCommand: sudo sshd -T | grep -i "^kexalgorithms"
versionCommand: ssh -V
identifiers:
  cpe: cpe:2.3:a:openbsd:openssh:-
  repology: openssh
  packages:
    - openssh-server
    - openssh
distroRows:
  - target: Debian 13 / Ubuntu 26.04
    version: 10.0p2 / 10.2p1
    status: default
    note:
      en: ML-KEM-768 preferred by default
      zh: 默认优先 ML-KEM-768
  - target: Ubuntu 24.04 / Debian 12
    version: 9.6p1 / 9.2p1
    status: partial
    note:
      en: sntrup761 hybrid only
      zh: 仅支持 sntrup761 非 NIST 混合
generatorPreset:
  os: debian-13
  service: openssh
versionRanges:
  productFamily: openssh
  scheme: openssh
  packages:
    - openssh
    - openssh-server
    - openssh-client
    - openssh-clients
  aliases:
    - openssh
    - sshd
    - ssh
  rules:
    - id: openssh-10-default-mlkem
      min: 10.0p1
      state: default_enabled
      evidenceState: capable
      algorithms:
        - mlkem768x25519-sha256
        - sntrup761x25519-sha512
      label: Capable (OpenSSH 10.0+ Default ML-KEM Preferred)
    - id: openssh-99-mlkem
      min: 9.9p1
      maxExclusive: 10.0p1
      state: capable
      evidenceState: capable
      algorithms:
        - mlkem768x25519-sha256
        - sntrup761x25519-sha512
      label: Capable (OpenSSH 9.9 ML-KEM Supported)
    - id: openssh-90-interim-sntrup
      min: 9.0p1
      maxExclusive: 9.9p1
      state: interim
      evidenceState: capable
      algorithms:
        - sntrup761x25519-sha512
      label: Interim PQC (OpenSSH 9.0–9.8 sntrup761 Hybrid; Upgrade to 9.9+ for ML-KEM)
    - id: openssh-below-90
      maxExclusive: 9.0p1
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Upstream < 9.0 (Classical SSH KEX; Check Distro Backports)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-openssh}
OpenSSH 10.0 made NIST ML-KEM-768 hybrid key exchange (`mlkem768x25519-sha256`) the default for SSH session confidentiality.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `9.9` |
| Default enabled | `10.0 (mlkem768x25519-sha256 default)` |
| ML-KEM (TLS 1.3) | SSH KEX: mlkem768x25519-sha256 |
| ML-DSA signatures | Pending IETF PQ host keys |
| X.509 / Certificates | N/A |
| Merkle Tree Certs (MTC) | N/A |

## Key caveats & gotchas

1) `ssh -Q kex` checks client capability, NOT `sshd` server runtime config; 2) CIS/Ansible hardening rules often pin `KexAlgorithms curve25519-sha256`, silently disabling ML-KEM. Keep an open admin session before reloading sshd!

## Upgrade & migration path

Check effective server config via `sudo sshd -T | grep -i kexalgorithms`, test syntax with `sudo sshd -t`, and keep an active session open.

## Verification command

```bash
sudo sshd -T | grep -i "^kexalgorithms"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `10.0p2 / 10.2p1` | default | ML-KEM-768 preferred by default |
| Ubuntu 24.04 / Debian 12 | `9.6p1 / 9.2p1` | partial | sntrup761 hybrid only |

## Related entries

- [[debian-13]] (related)
- [[ubuntu-24-04]] (related)
