---
id: fedora-44
kind: distro
status: published
topic: distros
title: Fedora Linux 44
description: OVH-PVE 真机实测：Fedora 44 内置 OpenSSL 3.5.9、OpenSSH 10.2p1 与 Go 1.26.10 构建的 Caddy 2.10.2；已实测 `DEFAULT → LEGACY → FUTURE` 策略切换与 `updatetls diff` 精确捕获。
summary: OVH-PVE 真机实测：Fedora 44 内置 OpenSSL 3.5.9、OpenSSH 10.2p1 与 Go 1.26.10 构建的 Caddy 2.10.2；已实测 `DEFAULT → LEGACY → FUTURE` 策略切换与 `updatetls diff` 精确捕获。
evidence: live_tested
aliases:
  - fedora-44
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
  - src-fedora-44
gotcha: 真机实证：切换 `update-crypto-policies --set LEGACY` 仅约束动态链接系统库的服务，Go 构建的 Caddy 仍独立协商 `X25519MLKEM768`。
upgradePath: 保持 `DEFAULT` 或 `FUTURE` 策略，并使用 `updatetls probe` 同时盘点系统动态链接服务与 Go/Rust 静态服务。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: Fedora 42+ (OpenSSL 3.5)
defaultEnabledVersion: Fedora 44 (OpenSSL 3.5.9 + OpenSSH 10.2p1 + Caddy 2.10.2)
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-fedora-44}
OVH-PVE 真机实测：Fedora 44 内置 OpenSSL 3.5.9、OpenSSH 10.2p1 与 Go 1.26.10 构建的 Caddy 2.10.2；已实测 `DEFAULT → LEGACY → FUTURE` 策略切换与 `updatetls diff` 精确捕获。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Fedora 42+ (OpenSSL 3.5)` |
| 默认启用版本 | `Fedora 44 (OpenSSL 3.5.9 + OpenSSH 10.2p1 + Caddy 2.10.2)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | OpenSSL 3.5.9 |
| X.509 / 证书体系 | OpenSSL 3.5.9 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

真机实证：切换 `update-crypto-policies --set LEGACY` 仅约束动态链接系统库的服务，Go 构建的 Caddy 仍独立协商 `X25519MLKEM768`。

## 升级与迁移建议

保持 `DEFAULT` 或 `FUTURE` 策略，并使用 `updatetls probe` 同时盘点系统动态链接服务与 Go/Rust 静态服务。

## 实测验证命令

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.9` | default | 默认 provider 完整支持 FIPS 203/204/205 |
| OpenSSH (OVH-PVE) | `10.2p1` | default | 实时广播 mlkem768x25519-sha256 |
| Caddy (OVH-PVE) | `2.10.2 (go1.26.10)` | default | 即使在 LEGACY 策略下仍协商 X25519MLKEM768 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
