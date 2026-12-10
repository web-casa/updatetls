---
id: oracle-linux-9
kind: distro
status: published
topic: distros
title: Oracle Linux 9 (EL9)
description: 仍在支持周期内的企业级 Linux 9 发行版（Premier Support 至 2032 年），自 Oracle Linux 9.7 起通过 OpenSSL 3.5 rebase 原生引入 ML-KEM/ML-DSA 并受 `crypto-policies` 管控（9.0–9.6 的 OpenSSL 3.0/3.2 无原生 ML-KEM）。
summary: 仍在支持周期内的企业级 Linux 9 发行版（Premier Support 至 2032 年），自 Oracle Linux 9.7 起通过 OpenSSL 3.5 rebase 原生引入 ML-KEM/ML-DSA 并受 `crypto-policies` 管控（9.0–9.6 的 OpenSSL 3.0/3.2 无原生 ML-KEM）。
evidence: official
aliases:
  - oracle-linux-9
  - ol-9
  - ol9
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: compares-with
    target: rhel-9
  - type: related
    target: oracle-linux-8
sources:
  - src-oracle-linux-9
gotcha: Oracle Linux 9.0–9.6（OpenSSL 3.0/3.2）不具备原生 ML-KEM；原生 ML-KEM 与 ML-DSA 随 Oracle Linux 9.7 的 OpenSSL 3.5 rebase 引入，且实际生效受 `update-crypto-policies` 与应用配置控制。
upgradePath: 升级至 Oracle Linux 9.7+（OpenSSL 3.5），检查 `update-crypto-policies --show` 并用 `updatetls probe` 实测线上端口；新建后量子优先业务推荐考虑 EL10。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 9.7 (OpenSSL 3.5 rebase)
defaultEnabledVersion: Policy-gated by crypto-policies (9.7+)
verifyCommand: cat /etc/oracle-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
---

## 后量子就绪度评估

:::claim{level=official source=src-oracle-linux-9}
Oracle Linux 9 官方支持持续至 2032 年。自 Oracle Linux 9.7 起，Oracle 通过 OpenSSL 3.5 rebase 正式引入原生 ML-KEM 与 ML-DSA 并由 `crypto-policies` 统一管控；早期的 9.0–9.6（OpenSSL 3.0/3.2）不含原生 ML-KEM。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `9.7 (OpenSSL 3.5 rebase)` |
| 默认启用版本 | `Policy-gated by crypto-policies (9.7+)` |
| TLS 1.3 ML-KEM | Native in OL 9.7+ (OpenSSL 3.5, policy-gated) |
| ML-DSA 数字签名 | Native in OL 9.7+ (OpenSSL 3.5) |
| X.509 / 证书体系 | Policy-gated (9.7+) |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

Oracle Linux 的 `/etc/os-release` 中 `ID="ol"`（UpdateTLS 自动归一化为 `ol-9`）。在 Oracle Linux 9.7+ 上，探针会直接匹配规范的 [[openssl-3-5]] 版本规则；仍停留在 9.0–9.6（`3.0.7`/`3.2.2`）的主机需升级至 9.7+ 并做实测验证。

## 升级与迁移建议

升级至 Oracle Linux 9.7+，使用 `update-crypto-policies --show` 排查系统策略，并用 `updatetls probe` 实测 TLS/SSH 协商曲线；长期演进可参考 [[rhel-9]] 与 [[rhel-10]]。

## 实测验证命令

```bash
cat /etc/oracle-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OL 9.7+) | `3.5.x (rebase)` | capable | 原生 FIPS 203 ML-KEM 与 ML-DSA；受 /etc/crypto-policies 控制 |
| OpenSSL (OL 9.0–9.6) | `3.0.7 / 3.2.2` | unsupported | 需升级至 OL 9.7+ 获取 OpenSSL 3.5 原生 ML-KEM |
| Go 1.27 Static CLI | `Independent` | default | 在 UEK 与 RHCK 内核上均可零依赖运行 |

## 关联条目

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[rhel-9]] (compares-with)
- [[oracle-linux-8]] (related)
