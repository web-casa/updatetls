---
id: mariadb
kind: runtime-db
status: published
topic: runtimes-dbs
title: MariaDB 11.x
description: 发行版打包的 MariaDB 动态链接系统 OpenSSL，在 OpenSSL 3.5+ 宿主机上启用 TLS 1.3 后即可继承 X25519MLKEM768 能力。
summary: 发行版打包的 MariaDB 动态链接系统 OpenSSL，在 OpenSSL 3.5+ 宿主机上启用 TLS 1.3 后即可继承 X25519MLKEM768 能力。
evidence: live_tested
aliases:
  - mariadb
lastReviewed: 2026-12-12
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-mariadb
gotcha: 需确认 `tls_version` 包含 TLSv1.3，并核实客户端 `libmariadb` 驱动同样链接 OpenSSL 3.5+。
upgradePath: 部署在 Debian 13 / Ubuntu 26.04 / RHEL 10 并启用 TLS 1.3，实测数据库连接握手。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 11.x linked to OpenSSL 3.5+
defaultEnabledVersion: Default on OpenSSL 3.5+ distros (Debian 13 / RHEL 10)
verifyCommand: ldd "$(which mariadbd)" | grep -E "ssl|crypto"
productFamily: mariadb
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-mariadb}
发行版打包的 MariaDB 动态链接系统 OpenSSL，在 OpenSSL 3.5+ 宿主机上启用 TLS 1.3 后即可继承 X25519MLKEM768 能力。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `11.x linked to OpenSSL 3.5+` |
| 默认启用版本 | `Default on OpenSSL 3.5+ distros (Debian 13 / RHEL 10)` |
| TLS 1.3 ML-KEM | Via system OpenSSL 3.5+ |
| ML-DSA 数字签名 | Via OpenSSL 3.5+ |
| X.509 / 证书体系 | Via OpenSSL 3.5+ |
| Merkle Tree 证书 (MTC) | N/A |

## 关键避坑与边界说明

需确认 `tls_version` 包含 TLSv1.3，并核实客户端 `libmariadb` 驱动同样链接 OpenSSL 3.5+。

## 升级与迁移建议

部署在 Debian 13 / Ubuntu 26.04 / RHEL 10 并启用 TLS 1.3，实测数据库连接握手。

## 实测验证命令

```bash
ldd "$(which mariadbd)" | grep -E "ssl|crypto"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `11.4+ / 11.8+` | capable | 链接系统 OpenSSL 3.5 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-12）

在 Debian 13（`CT 252`，`mariadbd 11.8.9-MariaDB-0+deb13u1` 动态链接 `OpenSSL 3.5.10`）实测：通过 `openssl s_client -starttls mysql -tls1_3` 成功协商 **`X25519MLKEM768`**（`TLS_AES_256_GCM_SHA384`）。
