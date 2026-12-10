---
id: kylin-v11
kind: distro
status: published
topic: distros
title: Kylin Linux Advanced Server V11
description: "Next-generation Kylin server release (Linux 6.6, OpenSSL 3.x baseline): native FIPS 203 ML-KEM availability depends on exact commercial maintenance pack—treat as unknown until verified live on target host."
summary: "Next-generation Kylin server release (Linux 6.6, OpenSSL 3.x baseline): native FIPS 203 ML-KEM availability depends on exact commercial maintenance pack—treat as unknown until verified live on target host."
evidence: official
aliases:
  - kylin-v11
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: kylin-v10-sp3
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
sources:
  - src-kylin-v11
gotcha: "Commercial Kylin V11 builds ship OpenSSL 3.x with vendor maintenance updates; native OpenSSL 3.5 ML-KEM is NOT assumed without live host verification (`openssl list -kem-algorithms` and `updatetls probe`)."
upgradePath: "Run `updatetls probe --policy gmt-tlcp` on your exact Kylin V11 host image; use Tongsuo 8.5+ or openHiTLS for GM/T compliance and Go 1.27/Rustls for deterministic international PQC."
pqcStatus: partial
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Verify host OpenSSL 3.x build live; deterministic via Tongsuo 8.5+ / Go 1.27 / Rustls
defaultEnabledVersion: Unknown / varies by commercial update channel (verify live)
capabilities:
  mlKemTls: Verify host OpenSSL 3.x live; deterministic via Tongsuo 8.5+ / Go 1.27
  mlDsaSig: Via Tongsuo 8.5+ / openHiTLS / Go 1.27
  x509MlDsa: Via Tongsuo 8.5+ / Go 1.27
  mtcSupport: Not yet verified
verifyCommand: cat /etc/os-release && openssl version && openssl list -kem-algorithms && updatetls probe --policy gmt-tlcp --out ./kylin-v11-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:kylinos:kylin_linux_advanced_server:v11
dimensions:
  systemOpenSSL: partial
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: Commercial OpenSSL 3.x / Linux 6.6 baseline; native ML-KEM backports or OpenSSL 3.5 updates must be verified directly on the host
distroRows:
  - target: OpenSSL (V11 commercial 3.x)
    version: 3.x (verify live)
    status: partial
    note:
      en: Verify exact minor version & ML-KEM provider on host before enabling Nginx/Apache PQC groups
      zh: 需在主机实测具体 OpenSSL 3.x 小版本与 ML-KEM Provider，切勿盲目假设
  - target: OpenSSH
    version: 9.x
    status: partial
    note:
      en: Interim sntrup761 KEX; verify live KEXINIT
      zh: 过渡态 sntrup761 KEX；需实测 KEXINIT
  - target: Tongsuo 8.5 / openHiTLS / Go 1.27
    version: Opt-in / Static
    status: default
    note:
      en: Deterministic GM/T + international PQC across Kunpeng/Phytium/Hygon/LoongArch64
      zh: 跨鲲鹏/飞腾/海光/龙芯提供确定性国密与国际后量子能力
---

## PQC readiness assessment

:::claim{level=official source=src-kylin-v11}
Kylin Linux Advanced Server V11 modernizes the Kylin server platform onto a Linux 6.6 kernel and OpenSSL 3.x userspace across x86_64, ARM64, and LoongArch64. Because commercial update repositories evolve independently, UpdateTLS conservatively treats system OpenSSL PQC capability on Kylin V11 as `unknown` until verified directly via `updatetls probe`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Verify host OpenSSL 3.x live; deterministic via Tongsuo 8.5+ / Go 1.27` |
| Default enabled | `Unknown / varies by commercial update channel` |
| ML-KEM (TLS 1.3) | Verify host OpenSSL 3.x live; deterministic via Tongsuo 8.5+ / Go 1.27 |
| ML-DSA signatures | Via Tongsuo 8.5+ / openHiTLS / Go 1.27 |
| X.509 / Certificates | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Never assume Kylin V11 stock OpenSSL includes ML-KEM without verifying `openssl list -kem-algorithms` on your exact host image.

## Upgrade & migration path

Upgrade legacy [[kylin-v10-sp3]] servers onto Kylin V11 for modern Linux 6.6 + OpenSSL 3.x foundations, deploy [[tongsuo]] 8.5+ or [[openhitls]] for GM/T compliance, and align with [[openeuler-24-03-lts]] engineering practices.
