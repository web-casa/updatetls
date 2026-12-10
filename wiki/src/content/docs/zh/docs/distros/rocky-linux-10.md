---
id: rocky-linux-10
kind: distro
status: published
topic: distros
title: Rocky Linux 10 (EL10)
description: OVH-PVE 真机实测：Rocky Linux 10 在默认 `DEFAULT` crypto-policy 下即具备 OpenSSL 3.5 与默认广播 `mlkem768x25519-sha256` 的 OpenSSH，是企业级 RPM 生态的后量子基线。
summary: OVH-PVE 真机实测：Rocky Linux 10 在默认 `DEFAULT` crypto-policy 下即具备 OpenSSL 3.5 与默认广播 `mlkem768x25519-sha256` 的 OpenSSH，是企业级 RPM 生态的后量子基线。
evidence: live_tested
aliases:
  - rocky-linux-10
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
  - src-rocky-linux-10
gotcha: 执行 `update-crypto-policies --set LEGACY` 或在 Nginx 中残留旧 `ssl_ecdh_curve` 会静默关闭系统服务 PQC，而静态 Go 服务不受系统策略影响。
upgradePath: 保持 `DEFAULT` 或 `FUTURE` 策略，清理旧曲线锁定，并用 `updatetls probe` 实测验证本机与跨机握手。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (OpenSSL 3.5 + OpenSSH 9.9+ DEFAULT)
verifyCommand: update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-rocky-linux-10}
OVH-PVE 真机实测：Rocky Linux 10 在默认 `DEFAULT` crypto-policy 下即具备 OpenSSL 3.5 与默认广播 `mlkem768x25519-sha256` 的 OpenSSH，是企业级 RPM 生态的后量子基线。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `10.0` |
| 默认启用版本 | `10.0 (OpenSSL 3.5 + OpenSSH 9.9+ DEFAULT)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | OpenSSL 3.5 |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

执行 `update-crypto-policies --set LEGACY` 或在 Nginx 中残留旧 `ssl_ecdh_curve` 会静默关闭系统服务 PQC，而静态 Go 服务不受系统策略影响。

## 升级与迁移建议

保持 `DEFAULT` 或 `FUTURE` 策略，清理旧曲线锁定，并用 `updatetls probe` 实测验证本机与跨机握手。

## 实测验证命令

```bash
update-crypto-policies --show && updatetls probe --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.x` | default | 默认 provider 启用 ML-KEM 与 ML-DSA |
| OpenSSH (OVH-PVE) | `9.9p1+` | default | 实时 KEXINIT 默认广播 mlkem768x25519-sha256 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
