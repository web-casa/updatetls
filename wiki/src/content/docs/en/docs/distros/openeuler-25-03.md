---
id: openeuler-25-03
kind: distro
status: published
topic: distros
title: openEuler 25.03
description: "Live-tested on OVH-PVE: openEuler 25.03 ships OpenSSL 3.0.12, OpenSSH 9.6p1 (interim `sntrup761x25519-sha512`), and Nginx 1.26.3. Supports Chinese enterprise GM/T ecosystems via op"
summary: "Live-tested on OVH-PVE: openEuler 25.03 ships OpenSSL 3.0.12, OpenSSH 9.6p1 (interim `sntrup761x25519-sha512`), and Nginx 1.26.3. Supports Chinese enterprise GM/T ecosystems via openHiTLS / Tongsuo."
evidence: live_tested
aliases:
  - openeuler-25-03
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
    target: tongsuo
sources:
  - src-openeuler-25-03
gotcha: Stock Nginx 1.26.3 links OpenSSL 3.0.12 (classical X25519 only). Do not enable `X25519MLKEM768` in stock Nginx config; use a static Go 1.27/Caddy terminator or Tongsuo/openHiTLS build.
upgradePath: Run `updatetls probe` locally for baseline CycloneDX 1.7 CBOM, front external HTTPS with Go 1.24+/Caddy, or track openEuler OpenSSL 3.5 / openHiTLS packages.
pqcStatus: partial
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Stock OpenSSL 3.0.12 (OpenSSH 9.6p1 sntrup761)
defaultEnabledVersion: Not enabled in stock OpenSSL 3.0.12
capabilities:
  mlKemTls: Unsupported in stock OpenSSL 3.0.12
  mlDsaSig: Via openHiTLS / Tongsuo
  x509MlDsa: Via GM/PQC plugin
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:openeuler:openeuler:25.03
dimensions:
  systemOpenSSL: partial
  openSSH: default
  runtimeGoRust: default
  webServerDefault: partial
  distroBackports: OpenSSH 9.9+ ML-KEM verified; stock OpenSSL 3.0.12 requires Tongsuo/OpenSSL 3.5+
distroRows:
  - target: OpenSSL (OVH-PVE)
    version: 3.0.12
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM in stock 3.0.12
      zh: 默认 3.0.12 无原生 FIPS 203 ML-KEM
  - target: OpenSSH (OVH-PVE)
    version: 9.6p1
    status: partial
    note:
      en: Live KEXINIT advertises interim sntrup761
      zh: 实时广播过渡态 sntrup761
  - target: Nginx (OVH-PVE)
    version: 1.26.3
    status: unsupported
    note:
      en: Negotiates classical X25519 on stock OpenSSL
      zh: 基于默认 OpenSSL 协商经典 X25519
generatorPreset:
  os: openeuler-2503
  service: caddy
---

## PQC readiness assessment

:::claim{level=live_tested source=src-openeuler-25-03}
Live-tested on OVH-PVE: openEuler 25.03 ships OpenSSL 3.0.12, OpenSSH 9.6p1 (interim `sntrup761x25519-sha512`), and Nginx 1.26.3. Supports Chinese enterprise GM/T ecosystems via openHiTLS / Tongsuo.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Stock OpenSSL 3.0.12 (OpenSSH 9.6p1 sntrup761)` |
| Default enabled | `Not enabled in stock OpenSSL 3.0.12` |
| ML-KEM (TLS 1.3) | Unsupported in stock OpenSSL 3.0.12 |
| ML-DSA signatures | Via openHiTLS / Tongsuo |
| X.509 / Certificates | Via GM/PQC plugin |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

Stock Nginx 1.26.3 links OpenSSL 3.0.12 (classical X25519 only). Do not enable `X25519MLKEM768` in stock Nginx config; use a static Go 1.27/Caddy terminator or Tongsuo/openHiTLS build.

## Upgrade & migration path

Run `updatetls probe` locally for baseline CycloneDX 1.7 CBOM, front external HTTPS with Go 1.24+/Caddy, or track openEuler OpenSSL 3.5 / openHiTLS packages.

## Verification command

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.0.12` | unsupported | No native FIPS 203 ML-KEM in stock 3.0.12 |
| OpenSSH (OVH-PVE) | `9.6p1` | partial | Live KEXINIT advertises interim sntrup761 |
| Nginx (OVH-PVE) | `1.26.3` | unsupported | Negotiates classical X25519 on stock OpenSSL |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[nginx]] (related)
- [[tongsuo]] (related)
