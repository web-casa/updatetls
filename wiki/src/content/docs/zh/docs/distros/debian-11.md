---
id: debian-11
kind: distro
status: published
topic: distros
title: Debian 11 (Bullseye LTS)
description: 老旧 LTS 系统，自带 OpenSSL 1.1.1w 与 glibc 2.31（内核 5.10）。系统服务无任何后量子能力，但纯静态 Go 1.27 二进制可直接运行审计。
summary: 老旧 LTS 系统，自带 OpenSSL 1.1.1w 与 glibc 2.31（内核 5.10）。系统服务无任何后量子能力，但纯静态 Go 1.27 二进制可直接运行审计。
evidence: official
aliases:
  - debian-11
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
  - src-debian-11
gotcha: 大量新版 Rust `gnu` 动态二进制会在 Debian 11 上直接报 `GLIBC_2.34 not found`；务必使用 `CGO_ENABLED=0` 静态 Go 或 `musl` 工具。
upgradePath: 规划操作系统迁移至 Debian 13，或短期通过外置 Caddy 2.10+ / 现代反代承接公网 TLS。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1w)
defaultEnabledVersion: Not supported
verifyCommand: updatetls probe --out ./bullseye-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-debian-11}
老旧 LTS 系统，自带 OpenSSL 1.1.1w 与 glibc 2.31（内核 5.10）。系统服务无任何后量子能力，但纯静态 Go 1.27 二进制可直接运行审计。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 1.1.1w)` |
| 默认启用版本 | `Not supported` |
| TLS 1.3 ML-KEM | Unsupported |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

大量新版 Rust `gnu` 动态二进制会在 Debian 11 上直接报 `GLIBC_2.34 not found`；务必使用 `CGO_ENABLED=0` 静态 Go 或 `musl` 工具。

## 升级与迁移建议

规划操作系统迁移至 Debian 13，或短期通过外置 Caddy 2.10+ / 现代反代承接公网 TLS。

## 实测验证命令

```bash
updatetls probe --out ./bullseye-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1w` | unsupported | 上游已 EOL 的 1.1.1 分支 |
| glibc / Kernel | `2.31 / 5.10` | capable | 兼容 Go 1.27 静态单二进制探针 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
