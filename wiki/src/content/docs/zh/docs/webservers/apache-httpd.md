---
id: apache-httpd
kind: webserver
status: published
topic: webservers
title: Apache HTTP Server (mod_ssl)
description: OVH-PVE 真机实测（Ubuntu 24.04 Apache 2.4.58）：`mod_ssl` 将 TLS 1.3 曲线直接委托给系统 OpenSSL；在 Debian 13 / Ubuntu 26.04 / RHEL 10 上原生可用，需防止 `SSLProtocol` 或 `SSLOpenSSLConfCmd Curves` 锁死。
summary: OVH-PVE 真机实测（Ubuntu 24.04 Apache 2.4.58）：`mod_ssl` 将 TLS 1.3 曲线直接委托给系统 OpenSSL；在 Debian 13 / Ubuntu 26.04 / RHEL 10 上原生可用，需防止 `SSLProtocol` 或 `SSLOpenSSLConfCmd Curves` 锁死。
evidence: live_tested
aliases:
  - apache-httpd
  - apache
  - apache2
  - httpd
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-apache-httpd
gotcha: 历史安全加固模板常包含 `SSLProtocol -all +TLSv1.2`（直接禁用 TLS 1.3 与 ML-KEM）或硬编码经典 `SSLOpenSSLConfCmd Curves`。
upgradePath: 确保开启 TLSv1.3，并在 OpenSSL 3.5+ 主机上配置 `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1`。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 2.4.x linked to OpenSSL 3.5+
defaultEnabledVersion: Depends on host OpenSSL & SSLOpenSSLConfCmd
verifyCommand: apache2ctl -t && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
productFamily: apache-httpd
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-apache-httpd}
OVH-PVE 真机实测（Ubuntu 24.04 Apache 2.4.58）：`mod_ssl` 将 TLS 1.3 曲线直接委托给系统 OpenSSL；在 Debian 13 / Ubuntu 26.04 / RHEL 10 上原生可用，需防止 `SSLProtocol` 或 `SSLOpenSSLConfCmd Curves` 锁死。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `2.4.x linked to OpenSSL 3.5+` |
| 默认启用版本 | `Depends on host OpenSSL & SSLOpenSSLConfCmd` |
| TLS 1.3 ML-KEM | Via OpenSSL 3.5+ |
| ML-DSA 数字签名 | Via OpenSSL 3.5+ |
| X.509 / 证书体系 | Via OpenSSL 3.5+ |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

历史安全加固模板常包含 `SSLProtocol -all +TLSv1.2`（直接禁用 TLS 1.3 与 ML-KEM）或硬编码经典 `SSLOpenSSLConfCmd Curves`。

## 升级与迁移建议

确保开启 TLSv1.3，并在 OpenSSL 3.5+ 主机上配置 `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1`。

## 实测验证命令

```bash
apache2ctl -t && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `2.4.6x (OpenSSL 3.5)` | default | 开启 TLS 1.3 即生效 ML-KEM |
| Ubuntu 24.04 (OVH-PVE) | `2.4.58 (OpenSSL 3.0.13)` | unsupported | 实测默认 OpenSSL 3.0 仅支持经典 TLS |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）
