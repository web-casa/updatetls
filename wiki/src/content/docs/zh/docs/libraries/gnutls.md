---
id: gnutls
kind: library
status: published
topic: libraries
title: GnuTLS
description: LGPL 许可的 TLS 密码库，广泛用于 Linux 系统组件、OpenConnect、Samba 及部分邮件/通信服务。
summary: LGPL 许可的 TLS 密码库，广泛用于 Linux 系统组件、OpenConnect、Samba 及部分邮件/通信服务。
evidence: official
aliases:
  - gnutls
  - libgnutls
  - libgnutls30
  - libgnutls30t64
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-gnutls
gotcha: 应用自定义 Priority String 及 RHEL/Fedora `crypto-policies` 会覆盖 GnuTLS 默认曲线组顺序。
upgradePath: 升级至 GnuTLS 3.8.10+（Debian 13 / Fedora 44 / RHEL 10）并核查应用 Priority String。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 3.8.9+ (ML-KEM hybrid groups)
defaultEnabledVersion: 3.8.10+ (policy-dependent)
verifyCommand: gnutls-cli --list | grep -iE "MLKEM|HYBRID"
productFamily: gnutls
---

## 后量子就绪度评估

:::claim{level=official source=src-gnutls}
LGPL 许可的 TLS 密码库，广泛用于 Linux 系统组件、OpenConnect、Samba 及部分邮件/通信服务。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.8.9+ (ML-KEM hybrid groups)` |
| 默认启用版本 | `3.8.10+ (policy-dependent)` |
| TLS 1.3 ML-KEM | 3.8.9+ (X25519MLKEM768) |
| ML-DSA 数字签名 | 3.8.10+ (ML-DSA) |
| X.509 / 证书体系 | In progress |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

应用自定义 Priority String 及 RHEL/Fedora `crypto-policies` 会覆盖 GnuTLS 默认曲线组顺序。

## 升级与迁移建议

升级至 GnuTLS 3.8.10+（Debian 13 / Fedora 44 / RHEL 10）并核查应用 Priority String。

## 实测验证命令

```bash
gnutls-cli --list | grep -iE "MLKEM|HYBRID"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Fedora 44 | `3.8.9+` | capable | 支持混合 ML-KEM 密钥交换 |
| Debian 12 / Ubuntu 24.04 | `3.7.x / 3.8.3` | unsupported | 无 FIPS 203 ML-KEM |
