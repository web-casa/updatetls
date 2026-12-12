---
id: ubuntu-22-04
kind: distro
status: published
topic: distros
title: Ubuntu 22.04 LTS (Jammy)
description: "Ubuntu 22.04 LTS post-quantum TLS guide: stock OpenSSL 3.0.2 lacks ML-KEM; compare upgrading to 26.04 LTS vs isolated OpenSSL 3.5 or Go TLS proxies."
summary: Standard support LTS shipping OpenSSL 3.0.2 and OpenSSH 8.9p1. System-linked services lack FIPS 203 ML-KEM; requires OS upgrade to 26.04 LTS or a Go 1.24+/1.27 static TLS terminator.
evidence: official
aliases:
  - ubuntu-22-04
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
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx-pqc-troubleshooting
sources:
  - src-ubuntu-22-04
gotcha: OpenSSH 8.9p1 predates even interim `sntrup761x25519-sha512` default enablement (added in 9.0). Do not copy OpenSSH 10 `mlkem768x25519-sha256` snippets onto Jammy.
upgradePath: Front public HTTPS with Caddy 2.10+ (static Go binary) today and schedule LTS upgrade to Ubuntu 26.04 LTS.
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: N/A (Stock OpenSSL 3.0.2)
defaultEnabledVersion: Not in stock repo
capabilities:
  mlKemTls: Unsupported in stock
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:canonical:ubuntu_linux:22.04
  repology: ubuntu_22_04
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: OpenSSL 3.0.2 + OpenSSH 8.9; static Go 1.24+/Caddy works independently
distroRows:
  - target: OpenSSL
    version: 3.0.2-0ubuntu1.x
    status: unsupported
    note:
      en: Classical TLS 1.3 only
      zh: 仅支持经典 TLS 1.3
  - target: OpenSSH
    version: 8.9p1
    status: unsupported
    note:
      en: Classical KEX only
      zh: 仅支持经典 KEX
  - target: Go 1.27 Static CLI
    version: Independent
    status: default
    note:
      en: Runs cleanly with CGO_ENABLED=0
      zh: CGO_ENABLED=0 零依赖直接运行
generatorPreset:
  os: ubuntu-2404
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-ubuntu-22-04}
Standard support LTS shipping OpenSSL 3.0.2 and OpenSSH 8.9p1. System-linked services lack FIPS 203 ML-KEM; requires OS upgrade to 26.04 LTS or a Go 1.24+/1.27 static TLS terminator.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (Stock OpenSSL 3.0.2)` |
| Default enabled | `Not in stock repo` |
| ML-KEM (TLS 1.3) | Unsupported in stock |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

OpenSSH 8.9p1 predates even interim `sntrup761x25519-sha512` default enablement (added in 9.0). Do not copy OpenSSH 10 `mlkem768x25519-sha256` snippets onto Jammy.

## Upgrade & migration path

Front public HTTPS with Caddy 2.10+ (static Go binary) today and schedule LTS upgrade to Ubuntu 26.04 LTS. If you must keep Nginx on Jammy without upgrading the OS, build `/opt/nginx-pqc` statically against OpenSSL 3.5.6+ per [[legacy-os-custom-openssl]].

**Actionable next steps:**
- Generate a tested Caddy/Nginx config for Ubuntu 22.04: [Production Config Generator](/en/generator/?os=ubuntu-2204&service=caddy)
- Run a zero-upload host audit (TLS + SSH + linked libraries): [Offline CLI Workbench](/en/audit/)
- Diagnosing Nginx `ssl_ecdh_curve` errors on Ubuntu 22.04? See [[nginx-pqc-troubleshooting]]

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `3.0.2-0ubuntu1.x` | unsupported | Classical TLS 1.3 only |
| OpenSSH | `8.9p1` | unsupported | Classical KEX only |
| Go 1.27 Static CLI | `Independent` | default | Runs cleanly with CGO_ENABLED=0 |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
