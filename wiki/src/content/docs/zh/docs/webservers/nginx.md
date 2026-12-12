---
id: nginx
kind: webserver
status: published
topic: webservers
title: Nginx
description: Nginx 的后量子能力完全取决于实际链接的 OpenSSL 版本，因此 `nginx -V` 与 `ssl_ecdh_curve` 排查缺一不可。
summary: Nginx 的后量子能力完全取决于实际链接的 OpenSSL 版本，因此 `nginx -V` 与 `ssl_ecdh_curve` 排查缺一不可。
evidence: live_tested
aliases:
  - nginx
  - openresty
  - nginx-core
  - nginx-full
lastReviewed: 2026-12-05
translatedFrom: 2026-12-05
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx-pqc-troubleshooting
sources:
  - src-nginx
gotcha: 1) 旧加固配置 `ssl_ecdh_curve X25519:secp384r1;` 会在 Debian 13 上屏蔽 ML-KEM；2) 在 Ubuntu 24.04 上写 `X25519MLKEM768` 会让 `nginx -t` 报错。重载前务必先做语法校验。
upgradePath: 先用 `nginx -V` 确认 OpenSSL 3.5+，配置带古典回退的 `ssl_ecdh_curve` 与 `$ssl_curve` 日志，经 `nginx -t` 校验后再手动重载。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: Linked OpenSSL >= 3.5.0
defaultEnabledVersion: Depends on OS OpenSSL & config
verifyCommand: nginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" && sudo nginx -t
productFamily: nginx
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-nginx}
Nginx 的后量子能力完全取决于实际链接的 OpenSSL 版本，因此 `nginx -V` 与 `ssl_ecdh_curve` 排查缺一不可。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | 需实际链接 `OpenSSL >= 3.5.0` |
| 默认启用版本 | 取决于系统 OpenSSL 版本与 `ssl_ecdh_curve` 配置 |
| TLS 1.3 ML-KEM | 通过 OpenSSL 3.5+ 继承 |
| ML-DSA 数字签名 | 通过 OpenSSL 3.5+ 继承 |
| X.509 / 证书体系 | 通过 OpenSSL 3.5+ 继承 |
| Merkle Tree 证书 (MTC) | 暂未验证 |

## 关键避坑与边界说明

1) 旧加固配置 `ssl_ecdh_curve X25519:secp384r1;` 会在 Debian 13 上屏蔽 ML-KEM；2) 在 Ubuntu 24.04 / AlmaLinux 8 上，哪怕换用 `nginx.org` 官方软件源，预编译包依然动态链接宿主机旧版 `libssl`，写 `X25519MLKEM768` 会让 `nginx -t` 直接报错。重载前务必先做语法校验。

## 升级与迁移建议

先用 `nginx -V` 确认 OpenSSL 3.5+，配置带古典回退的 `ssl_ecdh_curve` 与 `$ssl_curve` 日志，经 `nginx -t` 校验后再手动重载。

若宿主机为 AlmaLinux 8 / Rocky 8 / Debian 11–12 / Ubuntu 20.04–24.04 且暂不能升级系统，推荐使用 `./configure --prefix=/opt/nginx-pqc --with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.6` 将 OpenSSL 3.5+ **静态编译进独立目录的 `nginx` 单文件**（运行时零系统 `libssl.so` 依赖且不会被包管理器回滚，详见 [[legacy-os-custom-openssl]]）。

**直接可执行入口：**
- 按你的系统一键生成带预检与回滚的 Nginx 升级配置：[生产级后量子配置生成器](/zh/generator/?service=nginx)
- 遇到 `X25519MLKEM768` 不生效或 `nginx -t` 报错？查看 [[nginx-pqc-troubleshooting]]
- 同步配置 100 天 / 47 天短周期证书自动续签与无损 reload：查看 [[acme-short-lived-cert-automation]]
- 在源站零上传核验库链接、配置与本机握手：[离线审计工作台](/zh/audit/)

## 实测验证命令

```bash
nginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" && sudo nginx -t
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `OpenSSL 3.5` | 默认启用 (`default`) | 不被旧指令覆盖时即生效 |
| Ubuntu 24.04 / Debian 12 | `OpenSSL 3.0` | 暂不支持 (`unsupported`) | 仓库默认包不支持 ML-KEM |

## 关联条目

- [[openssl-3-5]]（前置依赖）
- [[debian-13]]（相关条目）
- [[legacy-os-custom-openssl]]（相关条目）
- [[nginx-pqc-troubleshooting]]（排错指南）
