---
id: oracle-linux-8
kind: distro
status: published
topic: distros
title: Oracle Linux 8 (EL8)
description: 仍在企业支持周期内（至 2029 年）的 EL8 基线，用户态默认搭载 OpenSSL 1.1.1k、OpenSSH 8.0p1 与 glibc 2.28，不支持原生 NIST ML-KEM。
summary: 仍在企业支持周期内（至 2029 年）的 EL8 基线，用户态默认搭载 OpenSSL 1.1.1k、OpenSSH 8.0p1 与 glibc 2.28，不支持原生 NIST ML-KEM。
evidence: official
aliases:
  - oracle-linux-8
  - ol-8
  - ol8
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: oracle-linux-9
  - type: compares-with
    target: rhel-8
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-oracle-linux-8
gotcha: Oracle Linux 8 官方支持虽持续至 2029 年，但无论如何升级 UEK 内核，用户态默认 OpenSSL 1.1.1k 与 OpenSSH 8.0p1 均无法协商 FIPS 203 ML-KEM。
upgradePath: 规划向 Oracle Linux 9 或 EL10 迁移；过渡期通过边缘代理（Caddy 2.10+ / Envoy）终止公网后量子 TLS，并在 OL8 主机本地运行 UpdateTLS 静态 Go 1.27 探针做资产盘点。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./ol8-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-oracle-linux-8}
Oracle Linux 8 处于企业维护支持期（至 2029 年），但其 EL8 用户态默认搭载 OpenSSL 1.1.1k 与 OpenSSH 8.0p1，不具备原生 NIST ML-KEM 能力。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 1.1.1k)` |
| 默认启用版本 | `Not supported` |
| TLS 1.3 ML-KEM | Unsupported |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

升级 Unbreakable Enterprise Kernel（UEK）并不会为用户态链接 OpenSSL 1.1.1k 的 Nginx/Apache/SSH 守护进程带来 TLS 1.3 ML-KEM 能力。

## 升级与迁移建议

长期建议规划迁移至 [[oracle-linux-9]] 或 EL10（[[rhel-10]]）。过渡期间可在 OL8 前端部署 [[caddy]] / [[envoy]] 后量子网关，并使用 UpdateTLS 零依赖静态 Go 1.27 探针盘点本地暴露端口。

## 实测验证命令

```bash
updatetls probe --target 127.0.0.1:443 --out ./ol8-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | 无原生 FIPS 203 ML-KEM 或 ML-DSA 支持 |
| OpenSSH | `8.0p1` | unsupported | 仅传统 SSH 密钥交换 |
| Go 1.27 Static CLI | `Independent` | default | 无需升级 glibc 即可在 UEK/RHCK 独立运行 |

## 关联条目

- [[openssl-3-5]] (related)
- [[oracle-linux-9]] (related)
- [[rhel-8]] (compares-with)
- [[rocky-linux-8]] (compares-with)
