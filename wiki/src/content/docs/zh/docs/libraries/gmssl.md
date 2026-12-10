---
id: gmssl
kind: library
status: published
topic: libraries
title: GmSSL (国密密码库)
description: 国内广泛使用的国密密码库，完整支持 SM2/SM3/SM4/SM9/ZUC、TLCP 及基于哈希的后量子签名（LMS/XMSS）。
summary: 国内广泛使用的国密密码库，完整支持 SM2/SM3/SM4/SM9/ZUC、TLCP 及基于哈希的后量子签名（LMS/XMSS）。
evidence: official
aliases:
  - gmssl
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: compares-with
    target: tongsuo
sources:
  - src-gmssl
gotcha: GmSSL 3.x 已重构为独立代码库（不再是 OpenSSL 分支），不可直接替代系统 `libssl.so`。
upgradePath: 结合中国 NGCC 后量子算法标准化进展与 GmSSL 3.x 更新规划国密后量子演进。
pqcStatus: partial
verificationTier: upstream_documented
minPqcVersion: 3.1+ (SM2/SM3/SM4/TLCP + LMS/XMSS)
defaultEnabledVersion: GM/T default; stateful hash-based PQ
verifyCommand: gmssl version
productFamily: gmssl
---

## 后量子就绪度评估

:::claim{level=official source=src-gmssl}
国内广泛使用的国密密码库，完整支持 SM2/SM3/SM4/SM9/ZUC、TLCP 及基于哈希的后量子签名（LMS/XMSS）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.1+ (SM2/SM3/SM4/TLCP + LMS/XMSS)` |
| 默认启用版本 | `GM/T default; stateful hash-based PQ` |
| TLS 1.3 ML-KEM | Tracking NGCC / PQC |
| ML-DSA 数字签名 | LMS / XMSS stateful PQ |
| X.509 / 证书体系 | SM2 X.509 / TLCP |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

GmSSL 3.x 已重构为独立代码库（不再是 OpenSSL 分支），不可直接替代系统 `libssl.so`。

## 升级与迁移建议

结合中国 NGCC 后量子算法标准化进展与 GmSSL 3.x 更新规划国密后量子演进。

## 实测验证命令

```bash
gmssl version
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| GM/T Applications | `3.1+` | partial | 完整国密 + 哈希后量子签名 |

## 关联条目

- [[tongsuo]]（compares-with）
