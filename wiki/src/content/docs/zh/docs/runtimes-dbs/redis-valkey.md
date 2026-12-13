---
id: redis-valkey
kind: runtime-db
status: published
topic: runtimes-dbs
title: Redis / Valkey (TLS)
description: Redis 与 Valkey 均通过 OpenSSL 实现可选的 `tls-port` 加密；在 OpenSSL 3.5+ 环境下开启 TLS 1.3 即可协商 X25519MLKEM768。
summary: Redis 与 Valkey 均通过 OpenSSL 实现可选的 `tls-port` 加密；在 OpenSSL 3.5+ 环境下开启 TLS 1.3 即可协商 X25519MLKEM768。
evidence: live_tested
aliases:
  - redis-valkey
  - redis
  - valkey
lastReviewed: 2026-12-13
translatedFrom: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-redis-valkey
gotcha: 默认 6379 端口为明文，且基于 Debian Bookworm 的官方容器镜像仍自带 OpenSSL 3.0。
upgradePath: 启用 `tls-port` 与 TLSv1.3，将容器基础镜像迁移至 Alpine 3.24 / Debian 13，并用 `updatetls probe --target tls://127.0.0.1:6379` 实测。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: Redis 7.2+ / Valkey 8.x (linked to OpenSSL 3.5+)
defaultEnabledVersion: Opt-in (`tls-port` + OpenSSL 3.5)
verifyCommand: updatetls probe --target "tls://127.0.0.1:6379"
productFamily: redis-valkey
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-redis-valkey}
Redis 与 Valkey 均通过 OpenSSL 实现可选的 `tls-port` 加密；在 OpenSSL 3.5+ 环境下开启 TLS 1.3 即可协商 X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Redis 7.2+ / Valkey 8.x (linked to OpenSSL 3.5+)` |
| 默认启用版本 | `Opt-in (`tls-port` + OpenSSL 3.5)` |
| TLS 1.3 ML-KEM | Via OpenSSL 3.5+ (TLS 1.3) |
| ML-DSA 数字签名 | Via OpenSSL 3.5+ |
| X.509 / 证书体系 | Via OpenSSL 3.5+ |
| Merkle Tree 证书 (MTC) | N/A |

## 关键避坑与边界说明

默认 6379 端口为明文，且基于 Debian Bookworm 的官方容器镜像仍自带 OpenSSL 3.0。

## 升级与迁移建议

启用 `tls-port` 与 TLSv1.3，将容器基础镜像迁移至 Alpine 3.24 / Debian 13，并用 `updatetls probe --target tls://127.0.0.1:6379` 实测。

## 实测验证命令

```bash
updatetls probe --target "tls://127.0.0.1:6379"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Valkey 8 / Redis 7.4+ | `OpenSSL 3.5 build` | capable | 需启用 tls-port 与 TLSv1.3 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-12 / 2026-12-13）

- **Debian 13（`CT 252`，`Redis server v=8.0.2` 动态链接 `OpenSSL 3.5.10`）**：开启 `--tls-port` 与 `TLSv1.3` 后直接协商 **`X25519MLKEM768`**（`TLS_AES_256_GCM_SHA384`）。
- **Rocky Linux 9.9（KVM 真机，`Valkey 8.1.12` 动态链接 `libssl.so.3.5.10`，2026-12-13）**：启用 `tls-port 6380` 时实测暴露两处典型生产坑：① 默认 SELinux `Enforcing` 策略会拒绝 `valkey-server` 绑定非默认端口 `6380`（需使用 `semanage port` 放行）；② 即使 `valkey-server` 运行时已映射 `OpenSSL 3.5.10`，受 EL9 系统 `DEFAULT` crypto-policy 约束，`updatetls probe --target rediss://127.0.0.1:6380` 实测仍降级为传统 **`X25519`**（`TLS_AES_128_GCM_SHA256`）。
