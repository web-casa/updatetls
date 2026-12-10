---
id: arch-linux
kind: distro
status: published
topic: distros
title: Arch Linux (Rolling)
description: OVH-PVE 真机实测：Arch Linux 滚动仓库已率先升级至 OpenSSL 4.1.1（`libcrypto.so.4`）、OpenSSH 10.6p2（默认 ML-KEM）与 PostgreSQL 18.7（`/var/lib/postgres/data`）。
summary: OVH-PVE 真机实测：Arch Linux 滚动仓库已率先升级至 OpenSSL 4.1.1（`libcrypto.so.4`）、OpenSSH 10.6p2（默认 ML-KEM）与 PostgreSQL 18.7（`/var/lib/postgres/data`）。
evidence: live_tested
aliases:
  - arch-linux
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
  - src-arch-linux
gotcha: OpenSSL 4.x 将动态库 SONAME 升级至 `libcrypto.so.4` / `libssl.so.4`（部分老包可能仍并行链接 `.so.3`），且 Arch PG 18.7 默认 `ssl_groups` 仍为经典 `X25519:prime256v1`。
upgradePath: 核查进程映射的是 `libcrypto.so.4` 还是旧版 `.so.3`，并在 `/var/lib/postgres/data/postgresql.conf` 显式配置 `ssl_groups`。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: Rolling (2025-04+)
defaultEnabledVersion: Rolling (OpenSSL 4.1.1 + OpenSSH 10.6p2 + PostgreSQL 18.7)
verifyCommand: openssl version && updatetls probe --target "ssh://127.0.0.1:22" --target "postgres://127.0.0.1:5432?mode=auto"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-arch-linux}
OVH-PVE 真机实测：Arch Linux 滚动仓库已率先升级至 OpenSSL 4.1.1（`libcrypto.so.4`）、OpenSSH 10.6p2（默认 ML-KEM）与 PostgreSQL 18.7（`/var/lib/postgres/data`）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Rolling (2025-04+)` |
| 默认启用版本 | `Rolling (OpenSSL 4.1.1 + OpenSSH 10.6p2 + PostgreSQL 18.7)` |
| TLS 1.3 ML-KEM | Default (OpenSSL 4.1.1) |
| ML-DSA 数字签名 | OpenSSL 4.1.1 |
| X.509 / 证书体系 | OpenSSL 4.1.1 |
| Merkle Tree 证书 (MTC) | Tracking upstream |

## 关键避坑与边界说明

OpenSSL 4.x 将动态库 SONAME 升级至 `libcrypto.so.4` / `libssl.so.4`（部分老包可能仍并行链接 `.so.3`），且 Arch PG 18.7 默认 `ssl_groups` 仍为经典 `X25519:prime256v1`。

## 升级与迁移建议

核查进程映射的是 `libcrypto.so.4` 还是旧版 `.so.3`，并在 `/var/lib/postgres/data/postgresql.conf` 显式配置 `ssl_groups`。

## 实测验证命令

```bash
openssl version && updatetls probe --target "ssh://127.0.0.1:22" --target "postgres://127.0.0.1:5432?mode=auto"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `4.1.1 (libcrypto.so.4)` | default | 已实测兼容 OpenSSL 4.1.1 SONAME |
| OpenSSH (OVH-PVE) | `10.6p2` | default | 实时广播 mlkem768x25519-sha256 |
| PostgreSQL (OVH-PVE) | `18.7 (/var/lib/postgres/data)` | capable | UpdateTLS v2.0.3+ 自动发现，需配置 ssl_groups |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
