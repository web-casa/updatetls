---
id: debian-12
kind: distro
status: published
topic: distros
title: Debian 12 (Bookworm)
description: Bookworm 官方源自带 OpenSSL 3.0.15 与 OpenSSH 9.2（仅支持非 NIST 标准 sntrup761），系统动态链接的 Nginx/PostgreSQL 无法协商 X25519MLKEM768。
summary: Bookworm 官方源自带 OpenSSL 3.0.15 与 OpenSSH 9.2（仅支持非 NIST 标准 sntrup761），系统动态链接的 Nginx/PostgreSQL 无法协商 X25519MLKEM768。
evidence: live_tested
aliases:
  - debian-12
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
  - src-debian-12
gotcha: 在 stock Nginx 中直接添加 `ssl_ecdh_curve X25519MLKEM768;` 会导致 `nginx -t` 直接报错；且宿主机自带 `openssl` 也无法测试本机容器是否开启了 PQC，需用静态 Go 1.27 探针实测。
upgradePath: 计划升级至 Debian 13 (Trixie)，或在不动系统库的前提下前置 Caddy 2.10+（Go 1.24+ 静态编译）终结 HTTPS。
pqcStatus: partial
verificationTier: live_tested_ovh_pve
minPqcVersion: N/A (Stock OpenSSL 3.0.15)
defaultEnabledVersion: Not in stock repo
verifyCommand: updatetls probe --target 127.0.0.1:443 --sni example.com
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-debian-12}
Bookworm 官方源自带 OpenSSL 3.0.15 与 OpenSSH 9.2（仅支持非 NIST 标准 sntrup761），系统动态链接的 Nginx/PostgreSQL 无法协商 X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (Stock OpenSSL 3.0.15)` |
| 默认启用版本 | `Not in stock repo` |
| TLS 1.3 ML-KEM | Unsupported in stock |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

在 stock Nginx 中直接添加 `ssl_ecdh_curve X25519MLKEM768;` 会导致 `nginx -t` 直接报错；且宿主机自带 `openssl` 也无法测试本机容器是否开启了 PQC，需用静态 Go 1.27 探针实测。

## 升级与迁移建议

计划升级至 Debian 13 (Trixie)；若短期保留 Debian 12，可通过 `--with-openssl` 静态编译绑定 OpenSSL 3.5+ 的 Nginx（见 [[legacy-os-custom-openssl]]），或前置 Caddy 2.10+（Go 1.24+ 静态编译）终结 HTTPS。

## 实测验证命令

```bash
updatetls probe --target 127.0.0.1:443 --sni example.com
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.0.15` | unsupported | 无原生 FIPS 203 ML-KEM |
| OpenSSH | `9.2p1` | partial | 仅支持 sntrup761，无 ML-KEM-768 |
| Go 1.27 Static Binaries | `Independent` | default | 独立于系统 OpenSSL 直接协商 PQC |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[legacy-os-custom-openssl]]（related）
