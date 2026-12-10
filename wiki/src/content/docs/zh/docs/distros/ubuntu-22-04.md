---
id: ubuntu-22-04
kind: distro
status: published
topic: distros
title: Ubuntu 22.04 LTS (Jammy)
description: 主流 LTS 发行版，官方仓库内置 OpenSSL 3.0.2 与 OpenSSH 8.9p1。系统动态链接服务不具备 FIPS 203 ML-KEM 能力，需升级至 26.04 LTS 或前置 Go 1.24+/1.27 静态 TLS 终结器。
summary: 主流 LTS 发行版，官方仓库内置 OpenSSL 3.0.2 与 OpenSSH 8.9p1。系统动态链接服务不具备 FIPS 203 ML-KEM 能力，需升级至 26.04 LTS 或前置 Go 1.24+/1.27 静态 TLS 终结器。
evidence: official
aliases:
  - ubuntu-22-04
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
sources:
  - src-ubuntu-22-04
gotcha: 自带 OpenSSH 8.9p1 甚至早于过渡态 `sntrup761x25519-sha512` 默认启用版本（9.0），切勿直接套用 OpenSSH 10 的 ML-KEM 配置。
upgradePath: 短期可通过 Caddy 2.10+（静态 Go 二进制）前置终结公网 HTTPS，中期规划升级至 Ubuntu 26.04 LTS。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (Stock OpenSSL 3.0.2)
defaultEnabledVersion: Not in stock repo
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=official source=src-ubuntu-22-04}
主流 LTS 发行版，官方仓库内置 OpenSSL 3.0.2 与 OpenSSH 8.9p1。系统动态链接服务不具备 FIPS 203 ML-KEM 能力，需升级至 26.04 LTS 或前置 Go 1.24+/1.27 静态 TLS 终结器。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (Stock OpenSSL 3.0.2)` |
| 默认启用版本 | `Not in stock repo` |
| TLS 1.3 ML-KEM | Unsupported in stock |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

自带 OpenSSH 8.9p1 甚至早于过渡态 `sntrup761x25519-sha512` 默认启用版本（9.0），切勿直接套用 OpenSSH 10 的 ML-KEM 配置。

## 升级与迁移建议

短期可通过 Caddy 2.10+（静态 Go 二进制）前置终结公网 HTTPS，中期规划升级至 Ubuntu 26.04 LTS。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.0.2-0ubuntu1.x` | unsupported | 仅支持经典 TLS 1.3 |
| OpenSSH | `8.9p1` | unsupported | 仅支持经典 KEX |
| Go 1.27 Static CLI | `Independent` | default | CGO_ENABLED=0 零依赖直接运行 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
