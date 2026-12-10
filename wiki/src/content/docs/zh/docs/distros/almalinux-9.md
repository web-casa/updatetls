---
id: almalinux-9
kind: distro
status: published
topic: distros
title: AlmaLinux 9 (EL9)
description: 与 RHEL 9 ABI 兼容的企业级发行版，跟随 EL9 OpenSSL/OpenSSH 回移节奏并受 `crypto-policies` 统一策略约束。
summary: 与 RHEL 9 ABI 兼容的企业级发行版，跟随 EL9 OpenSSL/OpenSSH 回移节奏并受 `crypto-policies` 统一策略约束。
evidence: official
aliases:
  - almalinux-9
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
  - src-almalinux-9
gotcha: 与 Rocky 9 相同，底层库支持不等于 `DEFAULT` 策略下守护进程已激活 PQC，需用 `updatetls probe` 现场验证。
upgradePath: 实测现有服务协商结果，审查 `crypto-policies` 策略，或将新业务部署至 AlmaLinux 10。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 9.x (OpenSSL 3.5 backport stream)
defaultEnabledVersion: Policy-gated by crypto-policies
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=official source=src-almalinux-9}
与 RHEL 9 ABI 兼容的企业级发行版，跟随 EL9 OpenSSL/OpenSSH 回移节奏并受 `crypto-policies` 统一策略约束。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `9.x (OpenSSL 3.5 backport stream)` |
| 默认启用版本 | `Policy-gated by crypto-policies` |
| TLS 1.3 ML-KEM | Library capable (policy-gated) |
| ML-DSA 数字签名 | OpenSSL 3.5 backport |
| X.509 / 证书体系 | Policy-gated |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

与 Rocky 9 相同，底层库支持不等于 `DEFAULT` 策略下守护进程已激活 PQC，需用 `updatetls probe` 现场验证。

## 升级与迁移建议

实测现有服务协商结果，审查 `crypto-policies` 策略，或将新业务部署至 AlmaLinux 10。

## 实测验证命令

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| crypto-policies | `EL9 DEFAULT` | partial | 统一控制 OpenSSL 与 OpenSSH 算法列表 |
| Go 1.27 Static CLI | `Independent` | default | 不受宿主机策略影响独立运行 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
