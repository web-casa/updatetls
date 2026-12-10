---
id: chrome-chromium
kind: edge-client
status: published
topic: edge-clients
title: Google Chrome / Edge (Chromium)
description: Chrome 131+ 已全局默认启用 `X25519MLKEM768`。Google 于 2026 年 12 月 3 日宣布 Chrome 164+ 计划在 2027-03-15 停信 ECDSA P-256 CA 密钥，并发布抗量子根证书计划政策 1.0.0。
summary: Chrome 131+ 已全局默认启用 `X25519MLKEM768`。Google 于 2026 年 12 月 3 日宣布 Chrome 164+ 计划在 2027-03-15 停信 ECDSA P-256 CA 密钥，并发布抗量子根证书计划政策 1.0.0。
evidence: official
aliases:
  - chrome-chromium
  - chrome
  - chromium
  - edge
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
  - src-chrome-chromium
gotcha: 启用了 HSTS 且信任链含 ECDSA P-256 中间/根 CA 的站点将在 2027-03-15 遭遇不可跳过的全屏阻断，请务必通过 `/chrome-2027/` 提前核验完整信任链。
upgradePath: 使用 UpdateTLS `/chrome-2027/`（内置 Chrome Root Store v45）逐个核查公网域名，在 2027 年一季度前完成 P-256 CA 链轮换。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: Chrome 131+ (X25519MLKEM768)
defaultEnabledVersion: Chrome 131+ default; Chrome 164+ Mar 15, 2027 P-256 CA distrust
verifyCommand: updatetls scan --host your-domain.com
productFamily: chrome
---

## 后量子就绪度评估

:::claim{level=official source=src-chrome-chromium}
Chrome 131+ 已全局默认启用 `X25519MLKEM768`。Google 于 2026 年 12 月 3 日宣布 Chrome 164+ 计划在 2027-03-15 停信 ECDSA P-256 CA 密钥，并发布抗量子根证书计划政策 1.0.0。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Chrome 131+ (X25519MLKEM768)` |
| 默认启用版本 | `Chrome 131+ default; Chrome 164+ Mar 15, 2027 P-256 CA distrust` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | Chrome Root Program 1.0.0 |
| X.509 / 证书体系 | MTC track |
| Merkle Tree 证书 (MTC) | Quantum-resistant Root Program 1.0.0 |

## 关键避坑与边界说明

启用了 HSTS 且信任链含 ECDSA P-256 中间/根 CA 的站点将在 2027-03-15 遭遇不可跳过的全屏阻断，请务必通过 `/chrome-2027/` 提前核验完整信任链。

## 升级与迁移建议

使用 UpdateTLS `/chrome-2027/`（内置 Chrome Root Store v45）逐个核查公网域名，在 2027 年一季度前完成 P-256 CA 链轮换。

## 实测验证命令

```bash
updatetls scan --host your-domain.com
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Chrome 131+ / Edge 131+ | `BoringSSL` | default | TCP 与 QUIC 默认启用 X25519MLKEM768 |
| Chrome 164+ (Mar 15, 2027) | `Root Program Policy` | partial | 停止信任 ECDSA P-256 CA 密钥 |

## 关联条目

- [[openssl-3-5]]（related）
- [[boringssl]]（related）
