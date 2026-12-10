---
id: mysql
kind: runtime-db
status: published
topic: runtimes-dbs
title: MySQL 8.4 / 9.x
description: MySQL 的 TLS 1.3 密钥交换完全取决于 `mysqld` 是动态链接宿主机 OpenSSL 3.5+，还是自带旧版 OpenSSL 3.0 动态库。
summary: MySQL 的 TLS 1.3 密钥交换完全取决于 `mysqld` 是动态链接宿主机 OpenSSL 3.5+，还是自带旧版 OpenSSL 3.0 动态库。
evidence: official
aliases:
  - mysql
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
  - src-mysql
gotcha: Oracle 官方 MySQL 安装包常自带旧版 OpenSSL 3.0，即使装在 Debian 13 / RHEL 10 上也无法协商 ML-KEM；必须执行 `ldd $(which mysqld)` 核实。
upgradePath: 确认 `tls_version` 启用 TLSv1.3，核查 `mysqld` 链接的 OpenSSL 版本，必要时升级或前置 PQC TLS 代理。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 8.4 / 9.x linked to OpenSSL 3.5+
defaultEnabledVersion: Depends on OS/bundled OpenSSL
verifyCommand: ldd "$(which mysqld)" | grep -E "ssl|crypto"
productFamily: mysql
---

## 后量子就绪度评估

:::claim{level=official source=src-mysql}
MySQL 的 TLS 1.3 密钥交换完全取决于 `mysqld` 是动态链接宿主机 OpenSSL 3.5+，还是自带旧版 OpenSSL 3.0 动态库。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `8.4 / 9.x linked to OpenSSL 3.5+` |
| 默认启用版本 | `Depends on OS/bundled OpenSSL` |
| TLS 1.3 ML-KEM | Via OpenSSL 3.5+ linkage |
| ML-DSA 数字签名 | Via OpenSSL 3.5+ |
| X.509 / 证书体系 | Via OpenSSL 3.5+ |
| Merkle Tree 证书 (MTC) | N/A |

## 关键避坑与边界说明

Oracle 官方 MySQL 安装包常自带旧版 OpenSSL 3.0，即使装在 Debian 13 / RHEL 10 上也无法协商 ML-KEM；必须执行 `ldd $(which mysqld)` 核实。

## 升级与迁移建议

确认 `tls_version` 启用 TLSv1.3，核查 `mysqld` 链接的 OpenSSL 版本，必要时升级或前置 PQC TLS 代理。

## 实测验证命令

```bash
ldd "$(which mysqld)" | grep -E "ssl|crypto"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Distro-packaged (OpenSSL 3.5) | `8.4+ / 9.x` | capable | 继承系统 OpenSSL 3.5 曲线组 |
| Bundled OpenSSL 3.0 Tarball | `8.0 / 8.4` | unsupported | 仅经典 TLS 1.3 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）
