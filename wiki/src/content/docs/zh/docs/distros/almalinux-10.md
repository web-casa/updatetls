---
id: almalinux-10
kind: distro
status: published
topic: distros
title: AlmaLinux 10 (EL10)
description: EL10 企业级平台，默认内置 OpenSSL 3.5 与支持 ML-KEM 的 OpenSSH 及现代 `crypto-policies` 基线。
summary: EL10 企业级平台，默认内置 OpenSSL 3.5 与支持 ML-KEM 的 OpenSSH 及现代 `crypto-policies` 基线。
evidence: official
aliases:
  - almalinux-10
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
  - src-almalinux-10
gotcha: 迁移自老系统的 Nginx/Apache 配置，或静态打包旧版 OpenSSL 的第三方 RPM，仍会绕过宿主机 OpenSSL 3.5。
upgradePath: 使用 `updatetls probe` 逐一实测监听进程并导出 CycloneDX 1.7 CBOM 留存合规基线。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: "10.0"
defaultEnabledVersion: 10.0 (OpenSSL 3.5 + OpenSSH 9.9+)
verifyCommand: openssl version && updatetls probe --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=official source=src-almalinux-10}
EL10 企业级平台，默认内置 OpenSSL 3.5 与支持 ML-KEM 的 OpenSSH 及现代 `crypto-policies` 基线。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `10.0` |
| 默认启用版本 | `10.0 (OpenSSL 3.5 + OpenSSH 9.9+)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | OpenSSL 3.5 |
| X.509 / 证书体系 | OpenSSL 3.5 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

迁移自老系统的 Nginx/Apache 配置，或静态打包旧版 OpenSSL 的第三方 RPM，仍会绕过宿主机 OpenSSL 3.5。

## 升级与迁移建议

使用 `updatetls probe` 逐一实测监听进程并导出 CycloneDX 1.7 CBOM 留存合规基线。

## 实测验证命令

```bash
openssl version && updatetls probe --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `3.5.x` | default | 原生支持 FIPS 203/204/205 |
| OpenSSH | `9.9p1+` | default | 默认启用 mlkem768x25519-sha256 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
