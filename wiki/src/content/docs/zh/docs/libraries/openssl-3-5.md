---
id: openssl-3-5
kind: library
status: published
topic: libraries
title: OpenSSL 3.5 LTS
description: 首个在默认 Provider 内原生支持 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 与 FIPS 205 (SLH-DSA) 的 LTS 长期支持分支。注：OpenSSL 3.6 已于 2026-11-01 结束生命周期（EOL），生产建议停留在 3.5 LTS 或跟进 4.0/4.1。
summary: 首个在默认 Provider 内原生支持 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 与 FIPS 205 (SLH-DSA) 的 LTS 长期支持分支。注：OpenSSL 3.6 已于 2026-11-01 结束生命周期（EOL），生产建议停留在 3.5 LTS 或跟进 4.0/4.1。
evidence: live_tested
aliases:
  - openssl-3-5
  - openssl
  - libssl
  - libcrypto
  - openssl-libs
  - libssl3
  - libssl3t64
  - libcrypto3
  - openssl35
  - openssl35-libs
  - libssl35
  - openssl-quic
  - openssl-quic-libs
  - libssl-quic
lastReviewed: 2026-12-11
translatedFrom: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: related
    target: debian-13
  - type: related
    target: nginx
  - type: related
    target: postgresql
  - type: related
    target: legacy-os-custom-openssl
sources:
  - src-openssl-3-5
gotcha: 系统装了 OpenSSL 3.5 不等于业务已生效：OpenLiteSpeed 自带 BoringSSL、Go 用标准库、且显式曲线配置会覆盖默认组。
upgradePath: 逐个核对业务进程的动态库链接，并通过真实握手验证协商结果。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: 3.5.0
defaultEnabledVersion: 3.5.0
verifyCommand: openssl version && openssl list -kem-algorithms | grep -i ML-KEM
productFamily: openssl
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-openssl-3-5}
首个在默认 Provider 内原生支持 FIPS 203 (ML-KEM)、FIPS 204 (ML-DSA) 与 FIPS 205 (SLH-DSA) 的 LTS 长期支持分支。注：OpenSSL 3.6 已于 2026-11-01 结束生命周期（EOL），生产建议停留在 3.5 LTS 或跟进 4.0/4.1。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.5.0` |
| 默认启用版本 | `3.5.0` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) |
| ML-DSA 数字签名 | ML-DSA-44/65/87 + SLH-DSA |
| X.509 / 证书体系 | Supported |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

系统装了 OpenSSL 3.5 不等于业务已生效：OpenLiteSpeed 自带 BoringSSL、Go 用标准库、且显式曲线配置会覆盖默认组。

## 升级与迁移建议

逐个核对业务进程的动态库链接，并通过真实握手验证协商结果。

## 实测验证命令

```bash
openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / RHEL 10 | `3.5.x` | default | 官方源默认系统库 |
| Ubuntu 24.04 / Debian 12 | `3.0.x` | unsupported | 无原生 ML-KEM |

## 关联条目

- [[debian-13]]（related）
- [[nginx]]（related）
- [[postgresql]]（related）
