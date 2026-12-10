---
id: nss
kind: library
status: published
topic: libraries
title: Mozilla NSS
description: Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
summary: Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
evidence: official
aliases:
  - nss
  - mozilla-nss
  - libnss3
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-nss
gotcha: 在 RHEL/Rocky/Fedora 上系统 NSS 受 `/etc/crypto-policies/back-ends/nss.config` 控制，策略限制会覆盖库默认能力。
upgradePath: 保持 NSS >= 3.107 并检查 `crypto-policies` 后端配置。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: 3.105+ (X25519MLKEM768)
defaultEnabledVersion: 3.107+ (Firefox & Linux system NSS)
verifyCommand: rpm -q nss 2>/dev/null || dpkg -l libnss3
productFamily: nss
---

## 后量子就绪度评估

:::claim{level=official source=src-nss}
Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.105+ (X25519MLKEM768)` |
| 默认启用版本 | `3.107+ (Firefox & Linux system NSS)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | 3.112+ (ML-DSA) |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | Tracking IETF |

## 关键避坑与边界说明

在 RHEL/Rocky/Fedora 上系统 NSS 受 `/etc/crypto-policies/back-ends/nss.config` 控制，策略限制会覆盖库默认能力。

## 升级与迁移建议

保持 NSS >= 3.107 并检查 `crypto-policies` 后端配置。

## 实测验证命令

```bash
rpm -q nss 2>/dev/null || dpkg -l libnss3
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Firefox 132+ | `NSS 3.105+` | default | 默认启用 X25519MLKEM768 |
