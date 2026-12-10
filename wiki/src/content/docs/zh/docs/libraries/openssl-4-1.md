---
id: openssl-4-1
kind: library
status: published
topic: libraries
title: OpenSSL 4.0 / 4.1 (DTLS 1.3 & SM2-MLKEM)
description: OpenSSL 4.0（2026-04-14）在主线原生新增国密混合组 curveSM2MLKEM768，OpenSSL 4.1（2026-10-23，最新 4.1.1）新增 DTLS 1.3 ML-KEM 混合密钥交换；引入新 ABI（libcrypto.so.4）。
summary: OpenSSL 4.0（2026-04-14）在主线原生新增国密混合组 curveSM2MLKEM768，OpenSSL 4.1（2026-10-23，最新 4.1.1）新增 DTLS 1.3 ML-KEM 混合密钥交换；引入新 ABI（libcrypto.so.4）。
evidence: live_tested
aliases:
  - openssl-4-1
  - openssl
  - openssl-libs
  - libssl4
  - libcrypto4
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: supersedes
    target: openssl-3-5
sources:
  - src-openssl-4-1
gotcha: 滚动升级过渡期内，同一台主机上可能同时存在链接 `libcrypto.so.3` 与 `libcrypto.so.4` 的进程，务必通过 `updatetls probe` 核查真实内存映射。
upgradePath: 升级后核查守护进程实际链接的 SONAME，并对监听端口执行实时握手验证。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: 4.0.0 (curveSM2MLKEM768) / 4.1.0 (DTLS 1.3 ML-KEM)
defaultEnabledVersion: 4.0.0+ (latest 4.1.1 released 2026-12-01)
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
productFamily: openssl
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-openssl-4-1}
OpenSSL 4.0（2026-04-14）在主线原生新增国密混合组 curveSM2MLKEM768，OpenSSL 4.1（2026-10-23，最新 4.1.1）新增 DTLS 1.3 ML-KEM 混合密钥交换；引入新 ABI（libcrypto.so.4）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `4.0.0 (curveSM2MLKEM768) / 4.1.0 (DTLS 1.3 ML-KEM)` |
| 默认启用版本 | `4.0.0+ (latest 4.1.1 released 2026-12-01)` |
| TLS 1.3 ML-KEM | Default TLS 1.3 + DTLS 1.3 (4.1.0+) + curveSM2MLKEM768 (4.0.0+) |
| ML-DSA 数字签名 | Default Provider |
| X.509 / 证书体系 | Default Provider |
| Merkle Tree 证书 (MTC) | Upstream tracking |

## 关键避坑与边界说明

滚动升级过渡期内，同一台主机上可能同时存在链接 `libcrypto.so.3` 与 `libcrypto.so.4` 的进程，务必通过 `updatetls probe` 核查真实内存映射。

## 升级与迁移建议

升级后核查守护进程实际链接的 SONAME，并对监听端口执行实时握手验证。

## 实测验证命令

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Arch Linux (OVH-PVE) | `4.1.1` | default | 已实测 libcrypto.so.4 映射与 ML-KEM |

## 关联条目

- [[openssl-3-5]]（supersedes）
