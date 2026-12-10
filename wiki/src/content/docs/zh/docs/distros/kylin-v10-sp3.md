---
id: kylin-v10-sp3
kind: distro
status: published
topic: distros
title: 银河麒麟高级服务器操作系统 V10 SP3
description: 政企与金融信创存量主力操作系统（鲲鹏/飞腾/海光/龙芯全覆盖）：SP3 基线搭载 OpenSSL 1.1.1f 与 OpenSSH 8.2p1，无原生 FIPS 203 ML-KEM，建议保持系统库稳定并通过 Tongsuo/静态 Go 双轨演进。
summary: 政企与金融信创存量主力操作系统（鲲鹏/飞腾/海光/龙芯全覆盖）：SP3 基线搭载 OpenSSL 1.1.1f 与 OpenSSH 8.2p1，无原生 FIPS 203 ML-KEM，建议保持系统库稳定并通过 Tongsuo/静态 Go 双轨演进。
evidence: official
aliases:
  - kylin-v10-sp3
  - kylin-v10
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: kylin-v11
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: tongsuo
sources:
  - src-kylin-v10-sp3
gotcha: 银河麒麟 V10 SP3 默认 OpenSSL 1.1.1f 与 OpenSSH 8.2p1（商业发行版不同构建日期的国密补丁存在差异），均不支持原生 FIPS 203 ML-KEM，严禁在系统默认服务配置中直接写入 ML-KEM 曲线。
upgradePath: 保持系统 OpenSSL 1.1.1f 不变，国密合规采用 Tongsuo 8.5+ 网关，国际后量子流量通过纯 Go 1.27 静态二进制（支持 linux/arm64 与 linux/loong64）承接，并评估向银河麒麟 V11 演进。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: Not supported in stock OpenSSL 1.1.1f / OpenSSH 8.2p1 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock V10 SP3 RPMs
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./kylin-v10-audit
---

## 后量子与国密就绪度评估

:::claim{level=official source=src-kylin-v10-sp3}
银河麒麟高级服务器操作系统 V10 SP3 广泛部署于鲲鹏、飞腾、海光、兆芯与龙芯等国产服务器平台。其 SP3 基线搭载 OpenSSL 1.1.1f 与 OpenSSH 8.2p1，不具备原生 NIST FIPS 203 ML-KEM 能力，需将“国密密评合规”与“国际后量子迁移”分轨治理。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Not supported in stock OpenSSL 1.1.1f / OpenSSH 8.2p1` |
| 默认启用版本 | `Not supported in stock V10 SP3 RPMs` |
| TLS 1.3 ML-KEM | Unsupported in stock OpenSSL 1.1.1f (use Go 1.27 / Envoy / Traefik) |
| ML-DSA 数字签名 | Unsupported in stock OpenSSL 1.1.1f |
| X.509 / 证书体系 | Unsupported in stock OpenSSL 1.1.1f |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

不同构建批次与架构版的 V10 SP3 内核国密模块与商密补丁存在差异，请务必在目标主机离线执行 `updatetls probe --policy gmt-tlcp` 实测 `/proc/crypto` 与运行进程库。

## 升级与迁移建议

国密 TLCP 1.1 / RFC 8998 推荐前置 [[tongsuo]] 8.5+ 网关，对外国际后量子流量采用零依赖 [[go-1-27]] 静态工具链（内置 `linux/amd64`、`linux/arm64`、`linux/loong64`），并持续关注 [[kylin-v11]] 与 [[openeuler-24-03-lts]]。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./kylin-v10-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (V10 SP3 stock) | `1.1.1f` | unsupported | 默认 OpenSSL 1.1.1f；无原生 FIPS 203 ML-KEM |
| OpenSSH | `8.2p1` | unsupported | 低于 9.0 版本，仅支持经典密钥交换 |
| Tongsuo 8.5 / Go 1.27 | `Standalone` | default | 静态 Go 1.27 支持海光/鲲鹏/飞腾/龙芯；Tongsuo 提供 TLCP 1.1 与 RFC 8998 |

## 关联条目

- [[kylin-v11]] (related)
- [[openeuler-24-03-lts]] (related)
- [[tongsuo]] (related)
