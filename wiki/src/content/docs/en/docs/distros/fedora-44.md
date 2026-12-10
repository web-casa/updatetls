---
id: fedora-44
kind: distro
status: published
topic: distros
title: Fedora Linux 44
description: "Live-tested on OVH-PVE: Fedora 44 ships OpenSSL 3.5.9, OpenSSH 10.2p1, and Caddy 2.10.2 (built with Go 1.26.10). Verified live `DEFAULT → LEGACY → FUTURE` crypto-policy drift detec"
summary: "Live-tested on OVH-PVE: Fedora 44 ships OpenSSL 3.5.9, OpenSSH 10.2p1, and Caddy 2.10.2 (built with Go 1.26.10). Verified live `DEFAULT → LEGACY → FUTURE` crypto-policy drift detection via `updatetls diff`."
evidence: live_tested
aliases:
  - fedora-44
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
  - src-fedora-44
gotcha: "Verified empirically: switching `update-crypto-policies --set LEGACY` affects dynamically linked OpenSSL/OpenSSH daemons, while Go-compiled Caddy continues negotiating `X25519MLKEM768` independently."
upgradePath: Keep `DEFAULT` or `FUTURE` policy and audit both system-linked and statically compiled Go/Rust daemons with `updatetls probe`.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Fedora 42+ (OpenSSL 3.5)
defaultEnabledVersion: Fedora 44 (OpenSSL 3.5.9 + OpenSSH 10.2p1 + Caddy 2.10.2)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: OpenSSL 3.5.9
  x509MlDsa: OpenSSL 3.5.9
  mtcSupport: Not yet verified
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:fedoraproject:fedora:44
  repology: fedora_44
dimensions:
  systemOpenSSL: default
  openSSH: default
  runtimeGoRust: default
  webServerDefault: capable
  distroBackports: OpenSSL 3.5+ + OpenSSH 10.x; verified Caddy bypasses LEGACY crypto-policies
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.5.9
    status: default
    note:
      en: Full FIPS 203/204/205 in default provider
      zh: 默认 provider 完整支持 FIPS 203/204/205
  - target: OpenSSH (OVH-PVE)
    version: 10.2p1
    status: default
    note:
      en: mlkem768x25519-sha256 live advertised
      zh: 实时广播 mlkem768x25519-sha256
  - target: Caddy (OVH-PVE)
    version: 2.10.2 (go1.26.10)
    status: default
    note:
      en: Live X25519MLKEM768 even under LEGACY policy
      zh: 即使在 LEGACY 策略下仍协商 X25519MLKEM768
generatorPreset:
  os: fedora-44
  service: caddy
---

## PQC readiness assessment

:::claim{level=live_tested source=src-fedora-44}
Live-tested on OVH-PVE: Fedora 44 ships OpenSSL 3.5.9, OpenSSH 10.2p1, and Caddy 2.10.2 (built with Go 1.26.10). Verified live `DEFAULT → LEGACY → FUTURE` crypto-policy drift detection via `updatetls diff`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Fedora 42+ (OpenSSL 3.5)` |
| Default enabled | `Fedora 44 (OpenSSL 3.5.9 + OpenSSH 10.2p1 + Caddy 2.10.2)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | OpenSSL 3.5.9 |
| X.509 / Certificates | OpenSSL 3.5.9 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Verified empirically: switching `update-crypto-policies --set LEGACY` affects dynamically linked OpenSSL/OpenSSH daemons, while Go-compiled Caddy continues negotiating `X25519MLKEM768` independently.

## Upgrade & migration path

Keep `DEFAULT` or `FUTURE` policy and audit both system-linked and statically compiled Go/Rust daemons with `updatetls probe`.

## Verification command

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.9` | default | Full FIPS 203/204/205 in default provider |
| OpenSSH (OVH-PVE) | `10.2p1` | default | mlkem768x25519-sha256 live advertised |
| Caddy (OVH-PVE) | `2.10.2 (go1.26.10)` | default | Live X25519MLKEM768 even under LEGACY policy |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
