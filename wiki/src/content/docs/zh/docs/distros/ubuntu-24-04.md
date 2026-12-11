---
id: ubuntu-24-04
kind: distro
status: published
topic: distros
title: Ubuntu 24.04 LTS (Noble)
description: 当前云主机存量最大的 LTS 发行版，但自带 OpenSSL 3.0.13 早于 FIPS 203 标准，默认 Nginx/Apache 无法协商 X25519MLKEM768。
summary: 当前云主机存量最大的 LTS 发行版，但自带 OpenSSL 3.0.13 早于 FIPS 203 标准，默认 Nginx/Apache 无法协商 X25519MLKEM768。
evidence: live_tested
aliases:
  - ubuntu-24-04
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
  - src-ubuntu-24-04
gotcha: 直接抄网上的 `ssl_ecdh_curve X25519MLKEM768;` 到 Ubuntu 24.04 的 Nginx 配置中会立刻导致 `nginx -t` 报错失败。
upgradePath: 条件允许时升级至 Ubuntu 26.04 LTS；如需零系统升级过渡，可用 Caddy 2.10+ 静态二进制接管 443 端口。
pqcStatus: partial
verificationTier: live_tested_ovh_pve
minPqcVersion: N/A (OpenSSL 3.0.13)
defaultEnabledVersion: Not in stock repo
verifyCommand: openssl version && updatetls probe --target 127.0.0.1:443
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-ubuntu-24-04}
当前云主机存量最大的 LTS 发行版，但自带 OpenSSL 3.0.13 早于 FIPS 203 标准，默认 Nginx/Apache 无法协商 X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 3.0.13)` |
| 默认启用版本 | `Not in stock repo` |
| TLS 1.3 ML-KEM | Unsupported in stock |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

直接抄网上的 `ssl_ecdh_curve X25519MLKEM768;` 到 Ubuntu 24.04 的 Nginx 配置中会立刻导致 `nginx -t` 报错失败。

## 升级与迁移建议

条件允许时升级至 Ubuntu 26.04 LTS；如需在 Ubuntu 24.04 原地启用后量子 TLS，可通过 `--with-openssl` 静态编译绑定 OpenSSL 3.5+ 的 Nginx / `/opt/openssl-3.5` RPATH 隔离编译 Apache（见 [[legacy-os-custom-openssl]]），或用 Caddy 2.10+ 静态二进制接管 443 端口。

## 实测验证命令

```bash
openssl version && updatetls probe --target 127.0.0.1:443
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.0.13` | unsupported | 无原生 ML-KEM |
| OpenSSH | `9.6p1` | partial | 仅 sntrup761，非 NIST ML-KEM |
| Caddy (Official Repo) | `2.10+ (Go 1.24+)` | default | 不依赖系统 OpenSSL 3.0，开箱支持 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[legacy-os-custom-openssl]]（related）
