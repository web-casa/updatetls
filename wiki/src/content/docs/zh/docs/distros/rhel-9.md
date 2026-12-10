---
id: rhel-9
kind: distro
status: published
topic: distros
title: Red Hat Enterprise Linux 9 (RHEL 9)
description: 主流企业级 Linux 9 分支（支持至 2032 年 5 月），自 RHEL 9.7 起通过 OpenSSL 3.5 rebase 原生引入 ML-KEM/ML-DSA 并受 `update-crypto-policies` 管控（9.0–9.6 的 OpenSSL 3.0/3.2 无原生 ML-KEM）。
summary: 主流企业级 Linux 9 分支（支持至 2032 年 5 月），自 RHEL 9.7 起通过 OpenSSL 3.5 rebase 原生引入 ML-KEM/ML-DSA 并受 `update-crypto-policies` 管控（9.0–9.6 的 OpenSSL 3.0/3.2 无原生 ML-KEM）。
evidence: official
aliases:
  - rhel-9
  - rhel9
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: rhel-10
  - type: related
    target: openssh
  - type: compares-with
    target: rocky-linux-9
  - type: compares-with
    target: almalinux-9
sources:
  - src-rhel-9
gotcha: RHEL 9.0–9.6（OpenSSL 3.0/3.2）并不具备原生 FIPS 203 ML-KEM；原生 ML-KEM 与 ML-DSA 随 RHEL 9.7 的 OpenSSL 3.5 rebase 正式引入，且实际生效仍受 `update-crypto-policies` 与服务端配置制约。
upgradePath: 将存量 EL9 升级至 RHEL 9.7+（OpenSSL 3.5），核查 `update-crypto-policies --show` 并用 `updatetls probe` 实测握手；新建后量子优先业务推荐直接采用 RHEL 10。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 9.7 (OpenSSL 3.5 rebase)
defaultEnabledVersion: Policy-gated by crypto-policies (9.7+)
verifyCommand: cat /etc/redhat-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
---

## 后量子就绪度评估

:::claim{level=official source=src-rhel-9}
Red Hat Enterprise Linux 9 官方支持持续至 2032 年 5 月。系统级原生 ML-KEM 与 ML-DSA 随 RHEL 9.7 的 OpenSSL 3.5 rebase 正式引入（仍受 `update-crypto-policies` 与应用配置控制）；早期的 9.0–9.6（OpenSSL 3.0/3.2）不具备原生 ML-KEM。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `9.7 (OpenSSL 3.5 rebase)` |
| 默认启用版本 | `Policy-gated by crypto-policies (9.7+)` |
| TLS 1.3 ML-KEM | Native in RHEL 9.7+ (OpenSSL 3.5, policy-gated) |
| ML-DSA 数字签名 | Native in RHEL 9.7+ (OpenSSL 3.5) |
| X.509 / 证书体系 | Policy-gated (9.7+) |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

EL9 的小版本号非常关键：停留在 EUS 9.4 或 9.6 的主机仍运行 OpenSSL 3.0/3.2，不具备原生 ML-KEM。即便升级至 RHEL 9.7+（OpenSSL 3.5），仍须核实 `DEFAULT`/`FIPS` 加密策略以及 Nginx/Apache 的显式曲线配置。

## 升级与迁移建议

建议升级至搭载 [[openssl-3-5]] 的 RHEL 9.7+，执行 `update-crypto-policies --show` 并用 `updatetls probe --target` 实测线上端口；新建部署优先选择原生同时具备 OpenSSL 3.5 与 [[openssh]] 9.9+/10 的 [[rhel-10]]。

## 实测验证命令

```bash
cat /etc/redhat-release && update-crypto-policies --show && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (RHEL 9.7+) | `3.5.x (rebase)` | capable | 原生 FIPS 203 ML-KEM 与 ML-DSA；受 crypto-policies 策略管控 |
| OpenSSL (RHEL 9.0–9.6) | `3.0.7 / 3.2.2` | unsupported | 需升级至 RHEL 9.7+ 获取 OpenSSL 3.5 原生 ML-KEM |
| OpenSSH (EL9) | `8.7p1 (downstream patches)` | partial | 需用 updatetls probe 实测 KEXINIT 协商算法 |

## 关联条目

- [[openssl-3-5]] (related)
- [[rhel-10]] (related)
- [[openssh]] (related)
- [[rocky-linux-9]] (compares-with)
- [[almalinux-9]] (compares-with)
