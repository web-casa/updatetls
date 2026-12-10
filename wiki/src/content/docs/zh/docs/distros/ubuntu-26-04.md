---
id: ubuntu-26-04
kind: distro
status: published
topic: distros
title: Ubuntu 26.04 LTS
description: 新一代 Ubuntu LTS，默认搭载 OpenSSL 3.5 与 OpenSSH 10.2，全系统默认栈开箱支持混合 ML-KEM。
summary: 新一代 Ubuntu LTS，默认搭载 OpenSSL 3.5 与 OpenSSH 10.2，全系统默认栈开箱支持混合 ML-KEM。
evidence: live_tested
aliases:
  - ubuntu-26-04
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
  - type: related
    target: postgresql
sources:
  - src-ubuntu-26-04
gotcha: 通过 `do-release-upgrade` 就地升级会保留旧 `/etc/nginx` 与 `/etc/ssh/sshd_config`，其中的旧曲线锁定会继续屏蔽 ML-KEM。
upgradePath: 升级后立即用 `updatetls probe` 实测监听端口，确认从“库支持”真正变为“实测协商”。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: "26.04"
defaultEnabledVersion: 26.04 (OpenSSL 3.5 + OpenSSH 10.2)
verifyCommand: openssl version && ssh -Q kex | grep mlkem
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-ubuntu-26-04}
新一代 Ubuntu LTS，默认搭载 OpenSSL 3.5 与 OpenSSH 10.2，全系统默认栈开箱支持混合 ML-KEM。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `26.04` |
| 默认启用版本 | `26.04 (OpenSSL 3.5 + OpenSSH 10.2)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | OpenSSL 3.5 |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

通过 `do-release-upgrade` 就地升级会保留旧 `/etc/nginx` 与 `/etc/ssh/sshd_config`，其中的旧曲线锁定会继续屏蔽 ML-KEM。

## 升级与迁移建议

升级后立即用 `updatetls probe` 实测监听端口，确认从“库支持”真正变为“实测协商”。

## 实测验证命令

```bash
openssl version && ssh -Q kex | grep mlkem
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | 原生支持 FIPS 203/204/205 |
| OpenSSH | `10.2p1` | default | 默认优先 mlkem768x25519-sha256 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[postgresql]]（related）
