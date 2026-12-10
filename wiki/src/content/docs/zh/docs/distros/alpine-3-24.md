---
id: alpine-3-24
kind: distro
status: published
topic: distros
title: Alpine Linux 3.24 (musl)
description: OVH-PVE 真机实测（含 `link_down=1` 真实物理断网与非 root 用户权限降级测试）：Alpine 3.24 基于轻量 musl libc 提供 OpenSSL 3.5+，非常适合作为 PQC 容器基础镜像。
summary: OVH-PVE 真机实测（含 `link_down=1` 真实物理断网与非 root 用户权限降级测试）：Alpine 3.24 基于轻量 musl libc 提供 OpenSSL 3.5+，非常适合作为 PQC 容器基础镜像。
evidence: live_tested
aliases:
  - alpine-3-24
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
  - src-alpine-3-24
gotcha: 大量动态链接 glibc 的扫描工具无法在 Alpine musl 容器中运行；UpdateTLS 纯静态 `CGO_ENABLED=0` 二进制 0 依赖直接运行。
upgradePath: 将老旧 `alpine:3.19`/`3.20`（OpenSSL 3.1/3.3）镜像升级至 `alpine:3.24`，并用离线探针复测容器暴露端口。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: 3.22+ (OpenSSL 3.5)
defaultEnabledVersion: 3.24 (OpenSSL 3.5+ on musl)
verifyCommand: openssl version && updatetls probe --out /tmp/alpine-audit
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-alpine-3-24}
OVH-PVE 真机实测（含 `link_down=1` 真实物理断网与非 root 用户权限降级测试）：Alpine 3.24 基于轻量 musl libc 提供 OpenSSL 3.5+，非常适合作为 PQC 容器基础镜像。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.22+ (OpenSSL 3.5)` |
| 默认启用版本 | `3.24 (OpenSSL 3.5+ on musl)` |
| TLS 1.3 ML-KEM | Default (OpenSSL 3.5+) |
| ML-DSA 数字签名 | OpenSSL 3.5+ |
| X.509 / 证书体系 | OpenSSL 3.5+ |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

大量动态链接 glibc 的扫描工具无法在 Alpine musl 容器中运行；UpdateTLS 纯静态 `CGO_ENABLED=0` 二进制 0 依赖直接运行。

## 升级与迁移建议

将老旧 `alpine:3.19`/`3.20`（OpenSSL 3.1/3.3）镜像升级至 `alpine:3.24`，并用离线探针复测容器暴露端口。

## 实测验证命令

```bash
openssl version && updatetls probe --out /tmp/alpine-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (OVH-PVE) | `3.5.x (musl)` | default | musl 环境下原生支持 ML-KEM |
| UpdateTLS Static CLI | `0 NEEDED` | default | 已实测断网与非 root 0700/0600 落盘 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
