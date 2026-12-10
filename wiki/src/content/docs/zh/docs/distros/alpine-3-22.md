---
id: alpine-3-22
kind: distro
status: published
topic: distros
title: Alpine Linux 3.22 (musl)
description: 首个默认内置 OpenSSL 3.5 LTS 与 OpenSSH 10.0p1 的 Alpine 稳定分支（`main` 仓库安全支持至 2027 年 5 月，`community` 仓库仅支持至下一稳定版），是容器镜像原生获得 ML-KEM 的最低基线。
summary: 首个默认内置 OpenSSL 3.5 LTS 与 OpenSSH 10.0p1 的 Alpine 稳定分支（`main` 仓库安全支持至 2027 年 5 月，`community` 仓库仅支持至下一稳定版），是容器镜像原生获得 ML-KEM 的最低基线。
evidence: official
aliases:
  - alpine-3-22
  - alpine3.22
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: alpine-3-24
  - type: related
    target: nginx
sources:
  - src-alpine-3-22
gotcha: 容器基础镜像从 `alpine:3.21`（OpenSSL 3.3）升级到 `alpine:3.22`（OpenSSL 3.5）可在库层获得原生 ML-KEM，但如果 Nginx 显式限制了 `ssl_ecdh_curve` 或应用自带旧版静态 TLS 库，仍无法实际协商后量子密钥交换。
upgradePath: 将仍锁定在 `alpine:3.20`/`3.21` 的容器基础镜像升级至 `alpine:3.22` 或 `alpine:3.24`，并通过 `updatetls image-scan` 与 `updatetls probe` 验证镜像层与真实握手。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: "3.22"
defaultEnabledVersion: "3.22 (OpenSSL 3.5 + OpenSSH 10.0p1)"
verifyCommand: cat /etc/alpine-release && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
---

## 后量子就绪度评估

:::claim{level=official source=src-alpine-3-22}
Alpine Linux 3.22（`main` 仓库安全支持至 2027 年 5 月，`community` 仓库仅维护至下一稳定版发布）是首个将系统密码栈升级至 OpenSSL 3.5 LTS 与 OpenSSH 10.0p1 的稳定分支，也是轻量级容器基础镜像原生支持 ML-KEM 的里程碑起点。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.22` |
| 默认启用版本 | `3.22 (OpenSSL 3.5 + OpenSSH 10.0p1)` |
| TLS 1.3 ML-KEM | Default (OpenSSL 3.5 LTS) |
| ML-DSA 数字签名 | Supported (OpenSSL 3.5 LTS) |
| X.509 / 证书体系 | Supported |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

大量生产 Dockerfile 仍固定在 `alpine:3.20` 或 `alpine:3.21`（内置 OpenSSL 3.3，无原生 ML-KEM）。升级至 `alpine:3.22+` 即可获得 [[openssl-3-5]]，但仍需排查 Nginx 曲线配置及应用自带密码库。

## 升级与迁移建议

建议将生产基础镜像升级至 `alpine:3.22` 或更新的 [[alpine-3-24]]，并在 CI 中集成 `updatetls image-scan` 防止旧层残留。

## 实测验证命令

```bash
cat /etc/alpine-release && openssl version && openssl list -kem-algorithms | grep -i ML-KEM
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | 默认 Provider 原生支持 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA |
| OpenSSH | `10.0p1+` | default | 默认优先协商 mlkem768x25519-sha256 |

## 关联条目

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[alpine-3-24]] (related)
- [[nginx]] (related)
