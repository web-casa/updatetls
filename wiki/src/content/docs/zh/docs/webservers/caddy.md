---
id: caddy
kind: webserver
status: published
topic: webservers
title: Caddy
description: 在 Rocky 8、Ubuntu 20.04/24.04、Debian 11/12 上无需升级系统即可启用后量子 HTTPS 的最快方案（直接复用 Go 标准库 TLS）。
summary: 在 Rocky 8、Ubuntu 20.04/24.04、Debian 11/12 上无需升级系统即可启用后量子 HTTPS 的最快方案（直接复用 Go 标准库 TLS）。
evidence: live_tested
aliases:
  - caddy
lastReviewed: 2026-12-01
translatedFrom: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: go-1-27
  - type: related
    target: debian-13
sources:
  - src-caddy
gotcha: 部分发行版仓库自带的旧版 Caddy（如 Ubuntu 24.04 的 2.6）是用 Go 1.22 编译的，务必核对二进制内嵌 Go 版本。
upgradePath: 安装官方 Caddy 2.10+ 并避免在 Caddyfile 中写死仅古典曲线。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: 2.9.1 (Go 1.24 build)
defaultEnabledVersion: 2.10+ (Go 1.24–1.27)
verifyCommand: caddy version && go version -m "$(which caddy)" | head -n 3
productFamily: caddy
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-caddy}
在 Rocky 8、Ubuntu 20.04/24.04、Debian 11/12 上无需升级系统即可启用后量子 HTTPS 的最快方案（直接复用 Go 标准库 TLS）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `2.9.1 (Go 1.24 build)` |
| 默认启用版本 | `2.10+ (Go 1.24–1.27)` |
| TLS 1.3 ML-KEM | Default (Go crypto/tls) |
| ML-DSA 数字签名 | Go 1.27 builds |
| X.509 / 证书体系 | Go 1.27 builds |
| Merkle Tree 证书 (MTC) | Tracking LE ACME MTC |

## 关键避坑与边界说明

部分发行版仓库自带的旧版 Caddy（如 Ubuntu 24.04 的 2.6）是用 Go 1.22 编译的，务必核对二进制内嵌 Go 版本。

## 升级与迁移建议

安装官方 Caddy 2.10+ 并避免在 Caddyfile 中写死仅古典曲线。

## 实测验证命令

```bash
caddy version && go version -m "$(which caddy)" | head -n 3
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Official Caddy Repo | `2.10+ (Go 1.24+)` | default | 开箱协商 X25519MLKEM768 |
| Ubuntu 24.04 Universe | `2.6.2 (Go 1.22)` | unsupported | 需替换为官方源版本 |

## 关联条目

- [[go-1-27]]（prerequisite）
- [[debian-13]]（related）
