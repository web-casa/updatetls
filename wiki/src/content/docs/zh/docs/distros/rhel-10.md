---
id: rhel-10
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 10 (RHEL 10)
description: EL10 企业级发行版家族，集成 OpenSSL 3.5 与 OpenSSH 9.9+/10，并通过 `update-crypto-policies` 统一治理。
summary: EL10 企业级发行版家族，集成 OpenSSL 3.5 与 OpenSSH 9.9+/10，并通过 `update-crypto-policies` 统一治理。
evidence: official
aliases:
  - rhel-10
lastReviewed: 2026-12-06
translatedFrom: 2026-12-06
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
sources:
  - src-rhel-10
gotcha: 切换至严格 `FIPS` 策略时，部分次版本可能影响非 FIPS 认证混合组的默认协商，需以实测为准。
upgradePath: 先核查 `update-crypto-policies --show`，再对真实业务端口运行 `updatetls probe` 验证。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (crypto-policies)
verifyCommand: update-crypto-policies --show && openssl list -kem-algorithms | grep -i ML-KEM
---

## 后量子就绪度评估

:::claim{level=official source=src-rhel-10}
EL10 企业级发行版家族，集成 OpenSSL 3.5 与 OpenSSH 9.9+/10，并通过 `update-crypto-policies` 统一治理。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `10.0` |
| 默认启用版本 | `10.0 (crypto-policies)` |
| TLS 1.3 ML-KEM | Default (via crypto-policies) |
| ML-DSA 数字签名 | OpenSSL 3.5 |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

切换至严格 `FIPS` 策略时，部分次版本可能影响非 FIPS 认证混合组的默认协商，需以实测为准。

## 升级与迁移建议

先核查 `update-crypto-policies --show`，再对真实业务端口运行 `updatetls probe` 验证。

## 实测验证命令

```bash
update-crypto-policies --show && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | 受 /etc/crypto-policies 统一控制 |
| OpenSSH | `9.9p1+` | default | 支持 ML-KEM-768 密钥交换 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
