---
id: rocky-linux-9
kind: distro
status: published
topic: distros
title: Rocky Linux 9 (EL9)
description: OVH-PVE 真机实测：Rocky 9 2026 年底更新已回移 OpenSSL 3.5.9 与 OpenSSH 9.9p1，但系统 `DEFAULT` crypto-policy 仍将实时 `sshd` 保持在经典 KEX，必须结合策略与实测核验。
summary: OVH-PVE 真机实测：Rocky 9 2026 年底更新已回移 OpenSSL 3.5.9 与 OpenSSH 9.9p1，但系统 `DEFAULT` crypto-policy 仍将实时 `sshd` 保持在经典 KEX，必须结合策略与实测核验。
evidence: live_tested
aliases:
  - rocky-linux-9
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
sources:
  - src-rocky-linux-9
gotcha: 在 EL9 上看到 `OpenSSL 3.5.9` 并不代表服务已启用 PQC——`/etc/crypto-policies/state/current` 会接管系统密码库与 OpenSSH 默认算法列表。
upgradePath: 使用 `updatetls probe` 实测各监听端口，评估 EL9 crypto-policies 子策略，或迁移至开箱启用 PQC 的 Rocky Linux 10。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 9.x (late-2026 OpenSSL 3.5.9 + OpenSSH 9.9p1 backport)
defaultEnabledVersion: Policy-restricted under DEFAULT crypto-policy
verifyCommand: cat /etc/crypto-policies/state/current && updatetls probe --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-rocky-linux-9}
OVH-PVE 真机实测：Rocky 9 2026 年底更新已回移 OpenSSL 3.5.9 与 OpenSSH 9.9p1，但系统 `DEFAULT` crypto-policy 仍将实时 `sshd` 保持在经典 KEX，必须结合策略与实测核验。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `9.x (late-2026 OpenSSL 3.5.9 + OpenSSH 9.9p1 backport)` |
| 默认启用版本 | `Policy-restricted under DEFAULT crypto-policy` |
| TLS 1.3 ML-KEM | Library capable (policy-gated) |
| ML-DSA 数字签名 | OpenSSL 3.5 backport |
| X.509 / 证书体系 | Policy-gated |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

在 EL9 上看到 `OpenSSL 3.5.9` 并不代表服务已启用 PQC——`/etc/crypto-policies/state/current` 会接管系统密码库与 OpenSSH 默认算法列表。

## 升级与迁移建议

使用 `updatetls probe` 实测各监听端口，评估 EL9 crypto-policies 子策略，或迁移至开箱启用 PQC 的 Rocky Linux 10。

## 实测验证命令

```bash
cat /etc/crypto-policies/state/current && updatetls probe --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.9 backport` | capable | 默认 provider 已具备 ML-KEM |
| OpenSSH (OVH-PVE) | `9.9p1` | partial | DEFAULT 策略下实时 sshd 仍为经典协商 |
| crypto-policies | `DEFAULT` | partial | 需自定义子策略或升级 EL10 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
