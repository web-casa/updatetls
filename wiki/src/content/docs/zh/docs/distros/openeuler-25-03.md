---
id: openeuler-25-03
kind: distro
status: published
topic: distros
title: openEuler 25.03
description: OVH-PVE 真机实测：openEuler 25.03 默认内置 OpenSSL 3.0.12、OpenSSH 9.6p1（支持过渡态 `sntrup761`）与 Nginx 1.26.3；面向信创与国密生态可结合 openHiTLS / Tongsuo 演进。
summary: OVH-PVE 真机实测：openEuler 25.03 默认内置 OpenSSL 3.0.12、OpenSSH 9.6p1（支持过渡态 `sntrup761`）与 Nginx 1.26.3；面向信创与国密生态可结合 openHiTLS / Tongsuo 演进。
evidence: live_tested
aliases:
  - openeuler-25-03
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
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
gotcha: 默认 Nginx 1.26.3 链接 OpenSSL 3.0.12（仅经典 X25519），切勿直接写入 `X25519MLKEM768`；可前置静态 Go 1.27 / Caddy 或采用 Tongsuo / openHiTLS 构建。
upgradePath: 使用 `updatetls probe` 建立本地 CycloneDX 1.7 基线，公网入口可前置 Caddy/Go 1.27，同时跟踪 openEuler 后续 OpenSSL 3.5 / openHiTLS 仓库更新。
pqcStatus: partial
verificationTier: live_tested_ovh_pve
minPqcVersion: Stock OpenSSL 3.0.12 (OpenSSH 9.6p1 sntrup761)
defaultEnabledVersion: Not enabled in stock OpenSSL 3.0.12
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-openeuler-25-03}
OVH-PVE 真机实测：openEuler 25.03 默认内置 OpenSSL 3.0.12、OpenSSH 9.6p1（支持过渡态 `sntrup761`）与 Nginx 1.26.3；面向信创与国密生态可结合 openHiTLS / Tongsuo 演进。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Stock OpenSSL 3.0.12 (OpenSSH 9.6p1 sntrup761)` |
| 默认启用版本 | `Not enabled in stock OpenSSL 3.0.12` |
| TLS 1.3 ML-KEM | Unsupported in stock OpenSSL 3.0.12 |
| ML-DSA 数字签名 | Via openHiTLS / Tongsuo |
| X.509 / 证书体系 | Via GM/PQC plugin |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

默认 Nginx 1.26.3 链接 OpenSSL 3.0.12（仅经典 X25519），切勿直接写入 `X25519MLKEM768`；可前置静态 Go 1.27 / Caddy 或采用 Tongsuo / openHiTLS 构建。

## 升级与迁移建议

使用 `updatetls probe` 建立本地 CycloneDX 1.7 基线，公网入口可前置 Caddy/Go 1.27，同时跟踪 openEuler 后续 OpenSSL 3.5 / openHiTLS 仓库更新。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.0.12` | unsupported | 默认 3.0.12 无原生 FIPS 203 ML-KEM |
| OpenSSH (OVH-PVE) | `9.6p1` | partial | 实时广播过渡态 sntrup761 |
| Nginx (OVH-PVE) | `1.26.3` | unsupported | 基于默认 OpenSSL 协商经典 X25519 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[tongsuo]]（related）
