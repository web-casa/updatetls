---
id: postgresql
kind: runtime-db
status: published
topic: runtimes-dbs
title: PostgreSQL (TLS)
description: PostgreSQL 18 引入多值 `ssl_groups` 指令，配合 OpenSSL 3.5+ 可在 SSLRequest 与 Direct TLS ALPN (`postgresql`) 两种模式下原生协商 X25519MLKEM768；而 PostgreSQL 17 及更早版本受限于 `ssl_ecdh_curve` 仍锁定经典曲线。
summary: PostgreSQL 18 引入多值 `ssl_groups` 指令，配合 OpenSSL 3.5+ 可在 SSLRequest 与 Direct TLS ALPN (`postgresql`) 两种模式下原生协商 X25519MLKEM768；而 PostgreSQL 17 及更早版本受限于 `ssl_ecdh_curve` 仍锁定经典曲线。
evidence: live_tested
aliases:
  - postgresql
  - postgres
  - pg
  - postgresql-server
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
  - src-postgresql
gotcha: OVH-PVE 真机实证：(1) Debian 13 PG 17.12 因 `OBJ_sn2nid()` 拒绝 X25519MLKEM768，即使底层是 OpenSSL 3.5.10 仍锁定 P-256；(2) Ubuntu 26.04 PG 18.7 出厂默认 `ssl_groups = X25519:prime256v1`，必须显式配置才启用 ML-KEM。
upgradePath: 核对服务端 `libssl` 链接，配置 `ssl_min_protocol_version` 与 `ssl_groups`，同时核查客户端容器基础镜像。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 18.0 (ssl_groups + OpenSSL 3.5)
defaultEnabledVersion: Not enabled by default in 18.7 (defaults to X25519:prime256v1)
verifyCommand: updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct"
productFamily: postgresql
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-postgresql}
PostgreSQL 18 引入多值 `ssl_groups` 指令，配合 OpenSSL 3.5+ 可在 SSLRequest 与 Direct TLS ALPN (`postgresql`) 两种模式下原生协商 X25519MLKEM768；而 PostgreSQL 17 及更早版本受限于 `ssl_ecdh_curve` 仍锁定经典曲线。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `18.0 (ssl_groups + OpenSSL 3.5)` |
| 默认启用版本 | `Not enabled by default in 18.7 (defaults to X25519:prime256v1)` |
| TLS 1.3 ML-KEM | Via OpenSSL 3.5 + ssl_groups |
| ML-DSA 数字签名 | Via OpenSSL 3.5 |
| X.509 / 证书体系 | Via OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | N/A |

## 关键避坑与边界说明

OVH-PVE 真机实证：(1) Debian 13 PG 17.12 因 `OBJ_sn2nid()` 拒绝 X25519MLKEM768，即使底层是 OpenSSL 3.5.10 仍锁定 P-256；(2) Ubuntu 26.04 PG 18.7 出厂默认 `ssl_groups = X25519:prime256v1`，必须显式配置才启用 ML-KEM。

## 升级与迁移建议

核对服务端 `libssl` 链接，配置 `ssl_min_protocol_version` 与 `ssl_groups`，同时核查客户端容器基础镜像。

## 实测验证命令

```bash
updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `PG 17/18 + OpenSSL 3.5` | capable | 需显式配置 ssl_groups 并核对客户端 |
| postgres:17-bookworm | `OpenSSL 3.0` | unsupported | 需迁移至 trixie 基础镜像 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-13）

- **Debian 13 KVM 真机（`PostgreSQL 17` 动态链接 `OpenSSL 3.5.10`）**：执行 `updatetls probe --target "postgres://127.0.0.1:5432?mode=auto"` 实测通过 `SSLRequest` 仅协商出传统 **`secp256r1 (P-256)`**（`TLS_AES_256_GCM_SHA384`，判定 `classical_only`），印证 PG 17 即使运行在 OpenSSL 3.5.10 宿主机上也不会自动启用混合 ML-KEM，需升级至 PostgreSQL 18+ 并显式配置 `ssl_groups = 'X25519MLKEM768:X25519'`，或在前端由支持 PQC 的代理终结 TLS。
