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
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx-pqc-troubleshooting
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
| 最低 PQC 支持版本 | 默认仓库不支持（`OpenSSL 3.0.2`） |
| 默认启用版本 | 官方源未提供 |
| TLS 1.3 ML-KEM | 默认仓库不支持 |
| ML-DSA 数字签名 | 不支持 |
| X.509 / 证书体系 | 不支持 |
| Merkle Tree 证书 (MTC) | 不支持 |

## 关键避坑与边界说明

自带 OpenSSH 8.9p1 甚至早于过渡态 `sntrup761x25519-sha512` 默认启用版本（9.0），切勿直接套用 OpenSSH 10 的 ML-KEM 配置。

## 升级与迁移建议

短期可通过 Caddy 2.10+（静态 Go 二进制）前置终结公网 HTTPS，中期规划升级至 Ubuntu 26.04 LTS。若暂不能升级系统且必须保留 Nginx，可参考 [[legacy-os-custom-openssl]] 将 OpenSSL 3.5.6 静态编入 `/opt/nginx-pqc` 隔离目录。

**直接可执行入口：**
- 生成适用于旧版 Ubuntu 的前置升级与回滚配置：[生产级后量子配置生成器](/zh/generator/?os=ubuntu-2204&service=caddy)
- 零上传离线盘点本机 OpenSSL、Nginx 与 OpenSSH：[离线审计工作台](/zh/audit/)
- 在 Ubuntu 22.04 上配置 Nginx 遇到 `ssl_ecdh_curve` 报错？查看 [[nginx-pqc-troubleshooting]]

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.0.2-0ubuntu1.x` | 暂不支持 (`unsupported`) | 仅支持经典 TLS 1.3 |
| OpenSSH | `8.9p1` | 暂不支持 (`unsupported`) | 仅支持经典 KEX |
| Go 1.27 Static CLI | 独立静态构建 | 默认支持 (`default`) | `CGO_ENABLED=0` 零依赖直接运行 |

## 关联条目

- [[openssl-3-5]]（相关条目）
- [[openssh]]（相关条目）
- [[nginx]]（相关条目）
- [[legacy-os-custom-openssl]]（旧系统升级指南）
- [[nginx-pqc-troubleshooting]]（排错指南）
