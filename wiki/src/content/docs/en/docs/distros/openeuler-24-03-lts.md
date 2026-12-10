---
id: openeuler-24-03-lts
kind: distro
status: published
topic: distros
title: openEuler 24.03 LTS
description: "Widely deployed 4-year enterprise LTS release of openEuler (supported through May 2028): GA/SP1–SP3 ship OpenSSL 3.0.12 (no native ML-KEM), while SP4 update repos introduce OpenSSL 3.5 packages alongside GM/T (Tongsuo/openHiTLS)."
summary: "Widely deployed 4-year enterprise LTS release of openEuler (supported through May 2028): GA/SP1–SP3 ship OpenSSL 3.0.12 (no native ML-KEM), while SP4 update repos introduce OpenSSL 3.5 packages alongside GM/T (Tongsuo/openHiTLS)."
evidence: official
aliases:
  - openeuler-24-03-lts
  - openeuler-24-03
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-25-03
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
  - type: related
    target: openssl-3-5
sources:
  - src-openeuler-24-03-lts
gotcha: "PQC readiness depends on service pack: openEuler 24.03 LTS GA and SP1–SP3 ship OpenSSL 3.0.12 (no native ML-KEM), whereas SP4 update repos include OpenSSL 3.5 packages—always verify active provider and crypto policy on the host, and separate GM/T compliance from PQC readiness."
upgradePath: Keep system OpenSSL intact, deploy Tongsuo 8.5+ or openHiTLS for GM/T + hybrid SM2-ML-KEM tracks, run Go 1.24+/Rustls binaries for international PQC, or evaluate next-gen openEuler releases with OpenSSL 3.5+.
pqcStatus: partial
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: Via Tongsuo 8.5+ / Go 1.24+ / Rustls (stock OpenSSL 3.0.12 has no native ML-KEM)
defaultEnabledVersion: Not default in stock OpenSSL 3.0.12
capabilities:
  mlKemTls: Via Tongsuo 8.5+ / Go 1.24+ / Rustls
  mlDsaSig: Via Tongsuo 8.5+ / openHiTLS / Go 1.27
  x509MlDsa: Via Tongsuo 8.5+ / Go 1.27
  mtcSupport: Not yet verified
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --out ./openeuler2403-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:openeuler:openeuler:24.03
  repology: openeuler_24_03
dimensions:
  systemOpenSSL: unsupported
  openSSH: partial
  runtimeGoRust: default
  webServerDefault: unsupported
  distroBackports: 4-year LTS through 2028-05; GA/SP1–SP3 ship OpenSSL 3.0.12, while SP4 updates add OpenSSL 3.5 packages (verify provider & live handshake)
distroRows:
  - target: OpenSSL (GA / SP1–SP3)
    version: 3.0.12
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM in GA–SP3 stock RPM
      zh: GA 至 SP3 默认 RPM 无原生 FIPS 203 ML-KEM
  - target: OpenSSL (24.03 LTS SP4)
    version: 3.5.x (update repo)
    status: capable
    note:
      en: OpenSSL 3.5 packages available in SP4 updates; verify live provider & policy
      zh: SP4 更新仓库已提供 OpenSSL 3.5 软件包；需实测 Provider 与策略生效情况
  - target: OpenSSH
    version: 9.6p1+
    status: partial
    note:
      en: Interim sntrup761 KEX; verify live KEXINIT
      zh: 过渡态 sntrup761 KEX；需实测 KEXINIT
  - target: Tongsuo 8.5 / Go 1.27
    version: Opt-in / Static
    status: default
    note:
      en: Verified GM/T (TLCP 1.1 / RFC 8998) + ML-KEM tracks
      zh: 支持国密（TLCP 1.1 / RFC 8998）与后量子双轨能力
---

## PQC readiness assessment

:::claim{level=official source=src-openeuler-24-03-lts}
openEuler 24.03 LTS (supported through May 2028) is the primary long-term enterprise openEuler baseline. GA and SP1–SP3 ship OpenSSL 3.0.12 (no native FIPS 203 ML-KEM), whereas SP4 update repos introduce OpenSSL 3.5 packages. OpenSSH 9.6+ provides interim `sntrup761` KEX, and modern Tongsuo/openHiTLS/Go toolchains run cleanly on ARM64 (Kunpeng) and x86_64.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Via Tongsuo 8.5+ / Go 1.24+ / Rustls` |
| Default enabled | `Not default in stock OpenSSL 3.0.12` |
| ML-KEM (TLS 1.3) | Via Tongsuo 8.5+ / Go 1.24+ / Rustls |
| ML-DSA signatures | Via Tongsuo 8.5+ / openHiTLS / Go 1.27 |
| X.509 / Certificates | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Do not confuse GM/T (SM2/SM3/SM4/TLCP) readiness with quantum resistance: classical SM2 is vulnerable to Shor's algorithm just like RSA and ECDSA. Track both tracks independently on openEuler 24.03 LTS.

## Upgrade & migration path

Use [[tongsuo]] 8.5.0+ or [[openhitls]] for GM/T + hybrid `curveSM2MLKEM768` deployments, run self-contained [[go-1-27]] / [[rustls]] services for international PQC, and follow [[openeuler-25-03]] and upcoming LTS milestones for native [[openssl-3-5]] integration.

## Verification command

```bash
cat /etc/os-release && openssl version && updatetls probe --out ./openeuler2403-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL (GA / SP1–SP3) | `3.0.12` | unsupported | No native FIPS 203 ML-KEM in GA–SP3 stock RPM |
| OpenSSL (24.03 LTS SP4) | `3.5.x (update repo)` | capable | OpenSSL 3.5 packages available in SP4 updates; verify live provider & policy |
| OpenSSH | `9.6p1+` | partial | Interim sntrup761 KEX; verify live KEXINIT |
| Tongsuo 8.5 / Go 1.27 | `Opt-in / Static` | default | Verified GM/T (TLCP 1.1 / RFC 8998) + ML-KEM tracks |

## Related entries

- [[openeuler-25-03]] (related)
- [[tongsuo]] (related)
- [[openhitls]] (related)
- [[openssl-3-5]] (related)
