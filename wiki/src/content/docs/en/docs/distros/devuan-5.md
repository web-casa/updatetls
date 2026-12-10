---
id: devuan-5
kind: distro
status: published
topic: distros
title: Devuan 5 (Daedalus · SysVinit)
description: "Live-tested on OVH-PVE (PID 1 = `init`, zero systemd): Devuan 5 tracks Debian 12 security updates (OpenSSL 3.0.22, OpenSSH 9.2p1, Nginx 1.22.1) and proves UpdateTLS has zero depend"
summary: "Live-tested on OVH-PVE (PID 1 = `init`, zero systemd): Devuan 5 tracks Debian 12 security updates (OpenSSL 3.0.22, OpenSSH 9.2p1, Nginx 1.22.1) and proves UpdateTLS has zero dependency on systemd."
evidence: live_tested
aliases:
  - devuan-5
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
  - src-devuan-5
gotcha: Same OpenSSL 3.0.x limits as Debian 12; service reloads use `/etc/init.d/<svc> reload` rather than `systemctl`.
upgradePath: Use static Caddy 2.10+ for public PQC TLS today, or plan migration to Devuan 6 (Excalibur, Debian 13 base).
pqcStatus: partial
verificationTier: live_tested_ovh_pve
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 3.0.22 + OpenSSH 9.2p1)
defaultEnabledVersion: Not in stock repo
capabilities:
  mlKemTls: Unsupported in stock
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:devuan:devuan:5
  repology: devuan_5_0
dimensions:
  systemOpenSSL: unsupported
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: SysVinit Debian 12 derivative; OpenSSH 9.2 sntrup761 active, stock OpenSSL 3.0.15
distroRows:
  - target: Init System (OVH-PVE)
    version: SysVinit (PID 1 = init)
    status: default
    note:
      en: UpdateTLS /proc & config audit verified zero-systemd
      zh: UpdateTLS 零 systemd 全链路实测通过
  - target: OpenSSL (OVH-PVE)
    version: 3.0.22
    status: unsupported
    note:
      en: Classical TLS 1.3 only
      zh: 仅经典 TLS 1.3
generatorPreset:
  os: debian-12
  service: caddy
---

## PQC readiness assessment

:::claim{level=live_tested source=src-devuan-5}
Live-tested on OVH-PVE (PID 1 = `init`, zero systemd): Devuan 5 tracks Debian 12 security updates (OpenSSL 3.0.22, OpenSSH 9.2p1, Nginx 1.22.1) and proves UpdateTLS has zero dependency on systemd.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 3.0.22 + OpenSSH 9.2p1)` |
| Default enabled | `Not in stock repo` |
| ML-KEM (TLS 1.3) | Unsupported in stock |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Same OpenSSL 3.0.x limits as Debian 12; service reloads use `/etc/init.d/<svc> reload` rather than `systemctl`.

## Upgrade & migration path

Use static Caddy 2.10+ for public PQC TLS today, or plan migration to Devuan 6 (Excalibur, Debian 13 base).

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Init System (OVH-PVE) | `SysVinit (PID 1 = init)` | default | UpdateTLS /proc & config audit verified zero-systemd |
| OpenSSL (OVH-PVE) | `3.0.22` | unsupported | Classical TLS 1.3 only |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
