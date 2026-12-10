---
id: ubuntu-20-04
kind: distro
status: published
topic: distros
title: Ubuntu 20.04 LTS (Focal)
description: 处于 ESM 阶段的老旧 Ubuntu LTS，自带 OpenSSL 1.1.1f 与 glibc 2.31，仓库默认包不支持后量子 TLS 或 SSH。
summary: 处于 ESM 阶段的老旧 Ubuntu LTS，自带 OpenSSL 1.1.1f 与 glibc 2.31，仓库默认包不支持后量子 TLS 或 SSH。
evidence: official
aliases:
  - ubuntu-20-04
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
  - src-ubuntu-20-04
gotcha: 即使站点前面套了 Cloudflare 边缘显示 X25519MLKEM768，回源到 Ubuntu 20.04 源站的链路依然是古典加密。
upgradePath: 规划迁移至 Ubuntu 26.04 LTS（OpenSSL 3.5 + OpenSSH 10.2），或短期使用 Caddy 2.10+ 前置反代。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1f)
defaultEnabledVersion: Not supported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./focal-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-ubuntu-20-04}
处于 ESM 阶段的老旧 Ubuntu LTS，自带 OpenSSL 1.1.1f 与 glibc 2.31，仓库默认包不支持后量子 TLS 或 SSH。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 1.1.1f)` |
| 默认启用版本 | `Not supported` |
| TLS 1.3 ML-KEM | Unsupported |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

即使站点前面套了 Cloudflare 边缘显示 X25519MLKEM768，回源到 Ubuntu 20.04 源站的链路依然是古典加密。

## 升级与迁移建议

规划迁移至 Ubuntu 26.04 LTS（OpenSSL 3.5 + OpenSSH 10.2），或短期使用 Caddy 2.10+ 前置反代。

## 实测验证命令

```bash
updatetls probe --target 127.0.0.1:443 --out ./focal-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1f` | unsupported | 常规支持已结束，无 ML-KEM |
| OpenSSH | `8.2p1` | unsupported | 仅古典密钥交换 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
