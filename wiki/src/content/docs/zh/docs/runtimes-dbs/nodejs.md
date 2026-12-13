---
id: nodejs
kind: runtime-db
status: published
topic: runtimes-dbs
title: Node.js (v22 / v24 / v26)
description: 官方 Node.js 默认静态内置 OpenSSL（除非使用 `--shared-openssl` 编译）。Node.js 24 LTS 起升级至 OpenSSL 3.5，在全平台为 HTTPS/fetch/TLS 原生启用 X25519MLKEM768。
summary: 官方 Node.js 默认静态内置 OpenSSL（除非使用 `--shared-openssl` 编译）。Node.js 24 LTS 起升级至 OpenSSL 3.5，在全平台为 HTTPS/fetch/TLS 原生启用 X25519MLKEM768。
evidence: live_tested
aliases:
  - nodejs
  - node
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
  - src-nodejs
gotcha: Node.js 20 / 22 LTS 静态内置 OpenSSL 3.0.x，即便部署在 Debian 13 或 Ubuntu 26.04 上也无 ML-KEM；务必执行 `node -p process.versions.openssl` 核对。
upgradePath: 将运行时升级至 Node.js 24 LTS+，并确认代码未将 `ecdhCurve` 写死为经典曲线。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: Node.js 24+ (OpenSSL 3.5 bundled)
defaultEnabledVersion: Node.js 24 LTS / 26 (X25519MLKEM768 default)
verifyCommand: node -p "process.versions.node + ' / OpenSSL ' + process.versions.openssl"
productFamily: nodejs
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-nodejs}
官方 Node.js 默认静态内置 OpenSSL（除非使用 `--shared-openssl` 编译）。Node.js 24 LTS 起升级至 OpenSSL 3.5，在全平台为 HTTPS/fetch/TLS 原生启用 X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Node.js 24+ (OpenSSL 3.5 bundled)` |
| 默认启用版本 | `Node.js 24 LTS / 26 (X25519MLKEM768 default)` |
| TLS 1.3 ML-KEM | Default in Node 24+ (OpenSSL 3.5) |
| ML-DSA 数字签名 | Node 24.7+ crypto API |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

Node.js 20 / 22 LTS 静态内置 OpenSSL 3.0.x，即便部署在 Debian 13 或 Ubuntu 26.04 上也无 ML-KEM；务必执行 `node -p process.versions.openssl` 核对。

## 升级与迁移建议

将运行时升级至 Node.js 24 LTS+，并确认代码未将 `ecdhCurve` 写死为经典曲线。

## 实测验证命令

```bash
node -p "process.versions.node + ' / OpenSSL ' + process.versions.openssl"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Node.js 24 LTS / 26 | `OpenSSL 3.5.x` | default | 跨平台原生启用 X25519MLKEM768 |
| Node.js 20 / 22 LTS | `OpenSSL 3.0.x` | unsupported | 内置 OpenSSL 3.0 无 ML-KEM |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-12 / 2026-12-13）

- **Debian 13 KVM 真机（官方二进制 `Node.js v24.11.1`，静态内置 `OpenSSL 3.5.4`，2026-12-13）**：默认 `node:https` 零额外曲线配置，实测 `updatetls probe --target https://127.0.0.1:9443` 直接协商 **`X25519MLKEM768`**（`TLS_AES_256_GCM_SHA384`），且静态 ELF 二进制准确归因为 `OpenSSL 3.5.4`。
- **Ubuntu 26.04 LTS（`CT 257`，系统包 `Node.js v22.22.1` 动态链接 `OpenSSL 3.5.5`，2026-12-12）**：`https.createServer` 成功协商 **`X25519MLKEM768`**，P50 延迟 **0.68 ms**（4 并发 **1,789 次握手/秒**，详见 [性能基准](/zh/benchmarks/)）；`SecP256r1MLKEM768` 与 `SecP384r1MLKEM1024` 默认未启用。
