---
id: boringssl
kind: library
status: published
topic: libraries
title: BoringSSL (Google)
description: Google 维护的 OpenSSL 分支，驱动 Chrome、Envoy 与 OpenLiteSpeed；是全球最早大规模上线 X25519MLKEM768 并推进 Chrome MTC 的核心密码库。
summary: Google 维护的 OpenSSL 分支，驱动 Chrome、Envoy 与 OpenLiteSpeed；是全球最早大规模上线 X25519MLKEM768 并推进 Chrome MTC 的核心密码库。
evidence: official
aliases:
  - boringssl
lastReviewed: 2026-12-11
translatedFrom: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx
  - type: related
    target: envoy
sources:
  - src-boringssl
gotcha: BoringSSL 不发布语义化版本号且通常静态编译进 Envoy/OpenLiteSpeed/gRPC 中，宿主机 OpenSSL 版本与这些应用完全无关。
upgradePath: 跟随宿主软件版本（如 Envoy 1.33+、OpenLiteSpeed 1.8.4+）升级，并以实时握手结果为准。若需在 AlmaLinux 8 / Debian 12 / Ubuntu 24.04 等旧版系统上将 BoringSSL 静态编译进 Nginx（`CMake + Ninja + -lstdc++`），请参考 [[legacy-os-custom-openssl]]。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: 2024-Q3+ (X25519MLKEM768)
defaultEnabledVersion: HEAD (Used in Chrome, Envoy, OpenLiteSpeed)
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com"
productFamily: boringssl
---

## 后量子就绪度评估

:::claim{level=official source=src-boringssl}
Google 维护的 OpenSSL 分支，驱动 Chrome、Envoy 与 OpenLiteSpeed；是全球最早大规模上线 X25519MLKEM768 并推进 Chrome MTC 的核心密码库。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `2024-Q3+ (X25519MLKEM768)` |
| 默认启用版本 | `HEAD (Used in Chrome, Envoy, OpenLiteSpeed)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | ML-DSA-65/87 |
| X.509 / 证书体系 | Experimental / MTC track |
| Merkle Tree 证书 (MTC) | Active Chrome MTC track |

## 关键避坑与边界说明

BoringSSL 不发布语义化版本号且通常静态编译进 Envoy/OpenLiteSpeed/gRPC 中，宿主机 OpenSSL 版本与这些应用完全无关。

## 升级与迁移建议

跟随宿主软件版本（如 Envoy 1.33+、OpenLiteSpeed 1.8.4+）升级，并以实时握手结果为准。若需在 AlmaLinux 8 / Debian 12 / Ubuntu 24.04 等旧版系统上将 BoringSSL 静态编译进 Nginx（`CMake + Ninja + -lstdc++`），请参考 [[legacy-os-custom-openssl]]。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Chrome / Chromium | `Bundled` | default | 全局默认启用 X25519MLKEM768 |
| Envoy / OpenLiteSpeed | `Static link` | capable | 取决于构建提交与监听器配置 |
