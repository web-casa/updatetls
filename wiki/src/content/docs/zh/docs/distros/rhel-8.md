---
id: rhel-8
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 8 (RHEL 8)
description: 处于维护支持期（至 2029 年 5 月）的企业级 Linux 8 基线，搭载 OpenSSL 1.1.1k、OpenSSH 8.0p1 与 glibc 2.28，不支持原生 FIPS 203 ML-KEM。
summary: 处于维护支持期（至 2029 年 5 月）的企业级 Linux 8 基线，搭载 OpenSSL 1.1.1k、OpenSSH 8.0p1 与 glibc 2.28，不支持原生 FIPS 203 ML-KEM。
evidence: official
aliases:
  - rhel-8
  - rhel8
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: rhel-9
  - type: related
    target: rhel-10
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-rhel-8
gotcha: RHEL 8 维护支持虽持续至 2029 年 5 月，但系统级 `crypto-policies` 与 OpenSSL 1.1.1k 无法启用 NIST ML-KEM；仅独立静态 Go 1.24+/Rustls 应用或前置边缘反代可提供 PQC。
upgradePath: 建议规划向 RHEL 10（原生 OpenSSL 3.5）迁移；过渡期通过边缘代理终止公网 HTTPS，并用 UpdateTLS 静态 Go 1.27 探针对存量 EL8 节点做离线盘点。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
verifyCommand: update-crypto-policies --show && updatetls probe --target 127.0.0.1:443 --out ./rhel8-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-rhel-8}
Red Hat Enterprise Linux 8 维护支持持续至 2029 年 5 月，其默认 OpenSSL 1.1.1k 与 OpenSSH 8.0p1 不包含原生 FIPS 203/204 后量子算法。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 1.1.1k)` |
| 默认启用版本 | `Not supported` |
| TLS 1.3 ML-KEM | Unsupported |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

RHEL 8 的 `update-crypto-policies` 管控 OpenSSL 1.1.1k、GnuTLS 与 OpenSSH 8.0p1，但这些基础库本身不包含 ML-KEM 实现；常规安全更新不会自动为 EL8 带来后量子密钥交换。

## 升级与迁移建议

建议核心生产环境直接规划迁移至 [[rhel-10]]（原生 [[openssl-3-5]] 与 [[openssh]] 9.9+/10），或在过渡期通过 [[rhel-9]] 搭配 [[caddy]] / [[envoy]] 边缘网关平滑承接公网后量子流量。

## 实测验证命令

```bash
update-crypto-policies --show && updatetls probe --target 127.0.0.1:443 --out ./rhel8-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | 无原生 FIPS 203 ML-KEM 支持 |
| OpenSSH | `8.0p1` | unsupported | 仅传统 SSH 密钥交换 |
| Go 1.27 Static CLI | `Independent` | default | 无需升级 glibc 即可在 EL8 独立运行 |

## 关联条目

- [[openssl-3-5]] (related)
- [[rhel-9]] (related)
- [[rhel-10]] (related)
- [[rocky-linux-8]] (compares-with)
