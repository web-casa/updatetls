---
id: opensuse-leap-16
kind: distro
status: published
topic: distros
title: openSUSE Leap 16.0
description: OVH-PVE 真机实测：openSUSE Leap 16.0 虽内置 OpenSSL 3.5.0（具备 ML-KEM 能力），但在其默认 `crypto-policies=DEFAULT` 下，原生 Nginx 1.27.2 与 `sshd` 开箱实测仍回退经典 X25519 / 经典 KEX！
summary: OVH-PVE 真机实测：openSUSE Leap 16.0 虽内置 OpenSSL 3.5.0（具备 ML-KEM 能力），但在其默认 `crypto-policies=DEFAULT` 下，原生 Nginx 1.27.2 与 `sshd` 开箱实测仍回退经典 X25519 / 经典 KEX！
evidence: live_tested
aliases:
  - opensuse-leap-16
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
  - src-opensuse-leap-16
gotcha: 两项真机实测陷阱：(1) 看到 OpenSSL 3.5.0 不代表 Nginx/sshd 在 Leap 16 DEFAULT 策略下已协商 ML-KEM；(2) Leap 16 采用 usr-merge 布局，默认配置位于 `/usr/etc/ssh/sshd_config`（`/etc/ssh/sshd_config` 不存在），管理员覆盖放 `/etc/ssh/sshd_config.d/*.conf`。
upgradePath: 在 Nginx 显式配置 `ssl_ecdh_curve X25519MLKEM768:X25519;`、在 `/etc/ssh/sshd_config.d/` 调整 KEX 或切换 crypto-policies，并用 `updatetls probe` 实测。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 16.0 (OpenSSL 3.5.0)
defaultEnabledVersion: Policy-restricted under DEFAULT (verified classical out of box)
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-opensuse-leap-16}
OVH-PVE 真机实测：openSUSE Leap 16.0 虽内置 OpenSSL 3.5.0（具备 ML-KEM 能力），但在其默认 `crypto-policies=DEFAULT` 下，原生 Nginx 1.27.2 与 `sshd` 开箱实测仍回退经典 X25519 / 经典 KEX！
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `16.0 (OpenSSL 3.5.0)` |
| 默认启用版本 | `Policy-restricted under DEFAULT (verified classical out of box)` |
| TLS 1.3 ML-KEM | Capable (DEFAULT policy classical) |
| ML-DSA 数字签名 | OpenSSL 3.5.0 |
| X.509 / 证书体系 | OpenSSL 3.5.0 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

两项真机实测陷阱：(1) 看到 OpenSSL 3.5.0 不代表 Nginx/sshd 在 Leap 16 DEFAULT 策略下已协商 ML-KEM；(2) Leap 16 采用 usr-merge 布局，默认配置位于 `/usr/etc/ssh/sshd_config`（`/etc/ssh/sshd_config` 不存在），管理员覆盖放 `/etc/ssh/sshd_config.d/*.conf`。

## 升级与迁移建议

在 Nginx 显式配置 `ssl_ecdh_curve X25519MLKEM768:X25519;`、在 `/etc/ssh/sshd_config.d/` 调整 KEX 或切换 crypto-policies，并用 `updatetls probe` 实测。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.0` | capable | Provider 支持 ML-KEM，但受策略限制 |
| Nginx (OVH-PVE) | `1.27.2` | partial | 默认策略下实测协商经典 X25519 |
| OpenSSH (OVH-PVE) | `/usr/etc/ssh` | partial | Usr-merge 目录布局，UpdateTLS v2.0.3+ 已原生适配 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
