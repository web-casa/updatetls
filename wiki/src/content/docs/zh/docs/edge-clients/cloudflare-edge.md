---
id: cloudflare-edge
kind: edge-client
status: published
topic: edge-clients
title: Cloudflare Edge & Origin Pull
description: UpdateTLS 实测验证：Cloudflare 边缘默认与浏览器协商 `X25519MLKEM768`，但这会掩盖源站本身仍为经典 TLS 的盲区；同时大量 Universal SSL 证书链当前经由 GTS WE1（ECDSA P-256 中间 CA），需关注 2027-03-15 自动轮换。
summary: UpdateTLS 实测验证：Cloudflare 边缘默认与浏览器协商 `X25519MLKEM768`，但这会掩盖源站本身仍为经典 TLS 的盲区；同时大量 Universal SSL 证书链当前经由 GTS WE1（ECDSA P-256 中间 CA），需关注 2027-03-15 自动轮换。
evidence: live_tested
aliases:
  - cloudflare-edge
  - cloudflare
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-cloudflare-edge
gotcha: 公网在线检测只能测到“浏览器 → Cloudflare 边缘”！要确认“Cloudflare → 源站”是否协商 ML-KEM，必须在源站运行离线 `updatetls probe` 并开启 Full (Strict)。
upgradePath: 开启 Full (Strict) 与源站 TLS 1.3，将源站升级至 OpenSSL 3.5+/Caddy，并在 `/chrome-2027/` 持续追踪 CA 轮换。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: Enabled globally (2024+)
defaultEnabledVersion: Default on Edge + Full (Strict) Origin Pull
verifyCommand: updatetls scan --host cloudflare.com
productFamily: cloudflare-edge
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-cloudflare-edge}
UpdateTLS 实测验证：Cloudflare 边缘默认与浏览器协商 `X25519MLKEM768`，但这会掩盖源站本身仍为经典 TLS 的盲区；同时大量 Universal SSL 证书链当前经由 GTS WE1（ECDSA P-256 中间 CA），需关注 2027-03-15 自动轮换。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Enabled globally (2024+)` |
| 默认启用版本 | `Default on Edge + Full (Strict) Origin Pull` |
| TLS 1.3 ML-KEM | Default Edge (X25519MLKEM768) |
| ML-DSA 数字签名 | Tracking MTC |
| X.509 / 证书体系 | Chrome 2027 GTS WE1 watch |
| Merkle Tree 证书 (MTC) | Active partner with Let’s Encrypt / Chrome |

## 关键避坑与边界说明

公网在线检测只能测到“浏览器 → Cloudflare 边缘”！要确认“Cloudflare → 源站”是否协商 ML-KEM，必须在源站运行离线 `updatetls probe` 并开启 Full (Strict)。

## 升级与迁移建议

开启 Full (Strict) 与源站 TLS 1.3，将源站升级至 OpenSSL 3.5+/Caddy，并在 `/chrome-2027/` 持续追踪 CA 轮换。

## 实测验证命令

```bash
updatetls scan --host cloudflare.com
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Client → Cloudflare Edge | `Live Verified` | default | 实测默认协商 X25519MLKEM768 |
| Universal SSL (GTS WE1) | `Chrome 2027 Watch` | partial | 实测含 P-256 中间 CA，需在 2027-03 前复测自动轮换 |

## 关联条目

- [[openssl-3-5]]（related）
- [[boringssl]]（related）
