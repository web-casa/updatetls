---
id: curl
kind: ssh-proxy
status: published
topic: ssh-proxies
title: curl / libcurl
description: 最常用的 HTTP 客户端与基础库，PQC 能力完全取决于底层链接的 TLS 后端（通过 `curl -V` 确认），支持 `--curves X25519MLKEM768` 显式测试。
summary: 最常用的 HTTP 客户端与基础库，PQC 能力完全取决于底层链接的 TLS 后端（通过 `curl -V` 确认），支持 `--curves X25519MLKEM768` 显式测试。
evidence: live_tested
aliases:
  - curl
  - libcurl
lastReviewed: 2026-12-12
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
sources:
  - src-curl
gotcha: 老发行版自带的 `curl` 链接 OpenSSL 3.0 或旧 GnuTLS，执行 `--curves X25519MLKEM768` 会直接报错，不代表远端不支持 PQC。
upgradePath: 通过 `curl -V` 核对底层 TLS 库；在老系统上直接用自带 Go 1.27 协议栈的 `updatetls` 验证。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: Depends on TLS backend (OpenSSL 3.5 / AWS-LC / BoringSSL / NSS 3.105+)
defaultEnabledVersion: Default when linked to OpenSSL 3.5+ / AWS-LC
verifyCommand: curl -V && curl -sS --curves X25519MLKEM768 -I https://cloudflare.com | head -n 5
productFamily: curl
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-curl}
最常用的 HTTP 客户端与基础库，PQC 能力完全取决于底层链接的 TLS 后端（通过 `curl -V` 确认），支持 `--curves X25519MLKEM768` 显式测试。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Depends on TLS backend (OpenSSL 3.5 / AWS-LC / BoringSSL / NSS 3.105+)` |
| 默认启用版本 | `Default when linked to OpenSSL 3.5+ / AWS-LC` |
| TLS 1.3 ML-KEM | Backend-dependent (--curves) |
| ML-DSA 数字签名 | Backend-dependent |
| X.509 / 证书体系 | Backend-dependent |
| Merkle Tree 证书 (MTC) | Backend-dependent |

## 关键避坑与边界说明

老发行版自带的 `curl` 链接 OpenSSL 3.0 或旧 GnuTLS，执行 `--curves X25519MLKEM768` 会直接报错，不代表远端不支持 PQC。

## 升级与迁移建议

通过 `curl -V` 核对底层 TLS 库；在老系统上直接用自带 Go 1.27 协议栈的 `updatetls` 验证。

## 实测验证命令

```bash
curl -V && curl -sS --curves X25519MLKEM768 -I https://cloudflare.com | head -n 5
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / Fedora 44 | `OpenSSL 3.5 backend` | default | 默认启用 ML-KEM |
| Debian 12 / Ubuntu 24.04 | `OpenSSL 3.0 backend` | unsupported | 仅经典 TLS |

## 关联条目

- [[openssl-3-5]]（prerequisite）

## OVH-PVE 真机实测记录（2026-12-12）

在 Debian 13（`CT 252`）实测：系统仓库 `curl 8.14.1`（`libcurl/8.14.1 OpenSSL/3.5.10 nghttp3/1.8.0`）直接动态链接 `OpenSSL 3.5.10`，原生继承 TLS 1.3 `X25519MLKEM768`。
