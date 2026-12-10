---
id: redis-valkey
kind: runtime-db
status: published
topic: runtimes-dbs
title: Redis / Valkey (TLS)
description: Redis 与 Valkey 均通过 OpenSSL 实现可选的 `tls-port` 加密；在 OpenSSL 3.5+ 环境下开启 TLS 1.3 即可协商 X25519MLKEM768。
summary: Redis 与 Valkey 均通过 OpenSSL 实现可选的 `tls-port` 加密；在 OpenSSL 3.5+ 环境下开启 TLS 1.3 即可协商 X25519MLKEM768。
evidence: official
aliases:
  - redis-valkey
  - redis
  - valkey
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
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
verificationTier: upstream_documented
minPqcVersion: Redis 7.2+ / Valkey 8.x (linked to OpenSSL 3.5+)
defaultEnabledVersion: Opt-in (`tls-port` + OpenSSL 3.5)
verifyCommand: updatetls probe --target "tls://127.0.0.1:6379"
productFamily: redis-valkey
---

## 后量子就绪度评估

:::claim{level=official source=src-redis-valkey}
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
