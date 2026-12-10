---
id: uos-server-20
kind: distro
status: published
topic: distros
title: 统信 UOS 服务器操作系统 V20 (1070e)
description: 国内政企信创主流服务器版（1070e 系列，覆盖海光/鲲鹏/飞腾/龙芯）：随发行分支搭载 OpenSSL 1.1.1 或 3.0.x，均不含原生 FIPS 203 ML-KEM，建议通过 Tongsuo 8.5+ 与纯 Go 静态组件双轨落地。
summary: 国内政企信创主流服务器版（1070e 系列，覆盖海光/鲲鹏/飞腾/龙芯）：随发行分支搭载 OpenSSL 1.1.1 或 3.0.x，均不含原生 FIPS 203 ML-KEM，建议通过 Tongsuo 8.5+ 与纯 Go 静态组件双轨落地。
evidence: official
aliases:
  - uos-server-20
  - uos-20
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: kylin-v10-sp3
  - type: related
    target: tongsuo
sources:
  - src-uos-server-20
gotcha: 统信 UOS Server 20 不同行业分支（1060e/1070e、Euler/Anolis/Debian 基线）默认 OpenSSL（1.1.1 vs 3.0.x）与 OpenSSH 版本存在差异，均未确认原生 ML-KEM，请先在主机执行 `updatetls probe` 实测。
upgradePath: 保持系统库稳定，国密密评业务部署 Tongsuo 8.5+ 网关，国际后量子入口使用零依赖 Go 1.27 / Envoy / Traefik 静态二进制（含 `linux/amd64`、`linux/arm64`、`linux/loong64`）。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: Not default in stock UOS Server 20 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock UOS Server 20 OpenSSL 1.1.1/3.0
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./uos20-audit
---

## 后量子与国密就绪度评估

:::claim{level=official source=src-uos-server-20}
统信 UOS 服务器操作系统 V20（1070e 系列）覆盖海光/兆芯、鲲鹏/飞腾与龙芯架构，默认系统 OpenSSL（1.1.1 或 3.0.x）不包含原生 FIPS 203 ML-KEM。UpdateTLS 会阻断向不兼容系统库注入 ML-KEM 曲线，并支持通过 `updatetls probe --policy gmt-tlcp` 完成离线密评辅助取证。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Not default in stock UOS Server 20 (use Tongsuo 8.5+ / Go 1.27 static)` |
| 默认启用版本 | `Not supported in stock UOS Server 20 OpenSSL 1.1.1/3.0` |
| TLS 1.3 ML-KEM | Unsupported in stock OpenSSL 1.1.1/3.0 (use Go 1.27 / Envoy / Traefik) |
| ML-DSA 数字签名 | Via Tongsuo 8.5+ / Go 1.27 |
| X.509 / 证书体系 | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

由于 `1060e` / `1070e` 不同行业镜像上游基线不同，切勿仅凭 OS 名称推断 OpenSSL/OpenSSH 版本，请在节点本机实测映射库与 `/proc/crypto`。

## 升级与迁移建议

国密通道优先前置 [[tongsuo]] 8.5+ 网关，国际后量子流量通过 [[go-1-27]] / [[traefik]] / [[envoy]] 静态二进制落地，并与 [[openeuler-24-03-lts]]、[[kylin-v10-sp3]] 统一离线盘点口径。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./uos20-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (1070e stock) | `1.1.1 / 3.0.x` | unsupported | 随发行分支为 OpenSSL 1.1.1 或 3.0.x，均无原生 ML-KEM |
| OpenSSH | `8.x / 9.x` | unsupported | 需通过 ssh -V 实测；部分 1070e 基线为 OpenSSH 8.x |
| Tongsuo 8.5 / Go 1.27 | `Standalone` | default | 零依赖静态二进制支持海光/鲲鹏/飞腾/龙芯 |

## 关联条目

- [[openeuler-24-03-lts]] (related)
- [[kylin-v10-sp3]] (related)
- [[tongsuo]] (related)
