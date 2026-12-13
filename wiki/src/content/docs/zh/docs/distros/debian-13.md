---
id: debian-13
kind: distro
status: published
topic: distros
title: Debian 13 (Trixie)
description: 官方仓库直接内置 OpenSSL 3.5 与 OpenSSH 10.0，是 Debian 系列部署混合后量子 TLS 与 SSH 最省心的生产基线。
summary: 官方仓库直接内置 OpenSSL 3.5 与 OpenSSH 10.0，是 Debian 系列部署混合后量子 TLS 与 SSH 最省心的生产基线。
evidence: live_tested
aliases:
  - debian-13
lastReviewed: 2026-12-13
translatedFrom: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
  - type: related
    target: postgresql
sources:
  - src-debian-13
gotcha: 从旧系统迁移过来的 Nginx/Apache 配置常残留 `ssl_ecdh_curve X25519:secp384r1;`，会静默覆盖 OpenSSL 3.5 默认的 ML-KEM 组；同时基于 bookworm 的 Docker 容器仍停留在 OpenSSL 3.0。
upgradePath: 排查 `/etc/nginx` 与 `/etc/ssh/sshd_config` 中的显式曲线/KEX 锁定，并用 UpdateTLS Go 1.27 探针对监听端口执行实测验证。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: "13.0"
defaultEnabledVersion: 13.0 (OpenSSL 3.5 + OpenSSH 10.0)
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-debian-13}
官方仓库直接内置 OpenSSL 3.5 与 OpenSSH 10.0，是 Debian 系列部署混合后量子 TLS 与 SSH 最省心的生产基线。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `13.0` |
| 默认启用版本 | `13.0 (OpenSSL 3.5 + OpenSSH 10.0)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | OpenSSL 3.5 |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

从旧系统迁移过来的 Nginx/Apache 配置常残留 `ssl_ecdh_curve X25519:secp384r1;`，会静默覆盖 OpenSSL 3.5 默认的 ML-KEM 组；同时基于 bookworm 的 Docker 容器仍停留在 OpenSSL 3.0。

## 升级与迁移建议

排查 `/etc/nginx` 与 `/etc/ssh/sshd_config` 中的显式曲线/KEX 锁定，并用 UpdateTLS Go 1.27 探针对监听端口执行实测验证。

## 实测验证命令

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | 默认 provider 原生支持 FIPS 203/204/205 |
| OpenSSH | `10.0p2` | default | 默认优先协商 mlkem768x25519-sha256 |
| Nginx / HAProxy | `Linked to 3.5` | capable | 需开启 TLS 1.3 且不被旧曲线指令锁死 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[postgresql]]（related）

## OVH-PVE 真机实测记录（2026-12-13）

在 **Debian 13 Trixie（`6.12.121+deb13-cloud-amd64`，`OpenSSL 3.5.10 1 Dec 2026` + `OpenSSH_10.0p2 Debian-7+deb13u4`）** KVM 真机上完成多协议正负对照实测：
- **Nginx 同机对照**：`443` 端口配置 `ssl_ecdh_curve X25519MLKEM768:X25519` 实测协商 **`X25519MLKEM768`**（`observed_live`）；`8443` 端口显式锁定 `ssl_ecdh_curve X25519` 立即降级为传统 **`X25519`**（`classical_only`）。
- **OpenSSH 10.0p2 (`22`)**：实时 `SSH_MSG_KEXINIT` 首选算法为 **`mlkem768x25519-sha256`**（`observed_live`）。
- **PostgreSQL 17 (`5432`)**：即使动态链接 `OpenSSL 3.5.10`，实测 `SSLRequest` 仍仅协商 **`secp256r1 (P-256)`**（`classical_only`）。
- **Node.js v24.11.1 (`9443`)**：官方静态二进制（内置 `OpenSSL 3.5.4`）零额外配置直接协商 **`X25519MLKEM768`**（`observed_live`）。
