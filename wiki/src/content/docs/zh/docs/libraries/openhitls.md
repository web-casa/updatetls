---
id: openhitls
kind: library
status: published
topic: libraries
title: openHiTLS (国产开源密码库)
description: 面向国产与开源生态（openEuler 社区）的模块化密码与 TLS 基础库，同时内置国密（SM2/SM3/SM4/TLCP）与 NIST PQC（ML-KEM/ML-DSA/SLH-DSA）。
summary: 面向国产与开源生态（openEuler 社区）的模块化密码与 TLS 基础库，同时内置国密（SM2/SM3/SM4/TLCP）与 NIST PQC（ML-KEM/ML-DSA/SLH-DSA）。
evidence: official
aliases:
  - openhitls
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: compares-with
    target: tongsuo
sources:
  - src-openhitls
gotcha: 与主流 Nginx/OpenSSH 集成需通过 Provider 或应用层显式链接，不会自动替换宿主机 OpenSSL。
upgradePath: 在 openEuler 25.03+ 信创环境中评估 openHiTLS 以兼顾国密与后量子双重合规。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 0.3.3 (MulanPSL-2.0)
defaultEnabledVersion: Modular compile-time selection
verifyCommand: ldconfig -p | grep -i hitls
productFamily: openhitls
---

## 后量子就绪度评估

:::claim{level=official source=src-openhitls}
面向国产与开源生态（openEuler 社区）的模块化密码与 TLS 基础库，同时内置国密（SM2/SM3/SM4/TLCP）与 NIST PQC（ML-KEM/ML-DSA/SLH-DSA）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `0.3.3 (MulanPSL-2.0)` |
| 默认启用版本 | `Modular compile-time selection` |
| TLS 1.3 ML-KEM | Native ML-KEM + Hybrid |
| ML-DSA 数字签名 | Native ML-DSA & SLH-DSA |
| X.509 / 证书体系 | Supported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

与主流 Nginx/OpenSSH 集成需通过 Provider 或应用层显式链接，不会自动替换宿主机 OpenSSL。

## 升级与迁移建议

在 openEuler 25.03+ 信创环境中评估 openHiTLS 以兼顾国密与后量子双重合规。

## 实测验证命令

```bash
ldconfig -p | grep -i hitls
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| openEuler Ecosystem | `0.2+` | capable | 国密与 NIST PQC 一体化密码库 |

## 关联条目

- [[tongsuo]]（compares-with）
