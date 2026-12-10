---
id: openanolis-23
kind: distro
status: published
topic: distros
title: OpenAnolis 龙蜥 Anolis OS 23
description: 龙蜥社区新一代服务器发行版（Linux 6.6 + OpenSSL 3.0.x 基线）：具备完善的 Tongsuo 铜锁与信创多架构（x86_64/鲲鹏/龙芯）生态，原生 OpenSSL 3.0.x 不含 ML-KEM，建议双轨解耦部署。
summary: 龙蜥社区新一代服务器发行版（Linux 6.6 + OpenSSL 3.0.x 基线）：具备完善的 Tongsuo 铜锁与信创多架构（x86_64/鲲鹏/龙芯）生态，原生 OpenSSL 3.0.x 不含 ML-KEM，建议双轨解耦部署。
evidence: official
aliases:
  - openanolis-23
  - anolis-23
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openanolis-8
  - type: related
    target: tongsuo
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: openssl-3-5
sources:
  - src-openanolis-23
gotcha: Anolis OS 23 默认搭载 OpenSSL 3.0.x，不包含原生 FIPS 203 ML-KEM；同时具备紧密的 Tongsuo 国密集成，请严格区分“国密密评合规”与“后量子抗量子能力”。
upgradePath: 国密 TLCP 1.1 / RFC 8998 与实验性 SM2+ML-KEM 推荐部署 Tongsuo 8.5+；对外国际后量子流量可直接前置 Caddy、Traefik v3.6+、Envoy v1.36+ 或 Go 1.27 静态服务。
pqcStatus: partial
verificationTier: upstream_documented
minPqcVersion: Via Tongsuo 8.5+ / Go 1.24+ / Rustls (stock OpenSSL 3.0.x lacks native ML-KEM)
defaultEnabledVersion: Not default in stock OpenSSL 3.0.x
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./anolis23-audit
---

## 后量子与国密就绪度评估

:::claim{level=official source=src-openanolis-23}
OpenAnolis 龙蜥 Anolis OS 23 基于 Linux 6.6 内核与 OpenSSL 3.0.x，全面覆盖 x86_64、ARM64（鲲鹏/飞腾）及 LoongArch64（龙芯）架构。系统默认 OpenSSL 3.0.x 尚不含原生 FIPS 203 ML-KEM，建议国际抗量子与国内密评采用双轨解耦架构。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Via Tongsuo 8.5+ / Go 1.24+ / Rustls` |
| 默认启用版本 | `Not default in stock OpenSSL 3.0.x` |
| TLS 1.3 ML-KEM | Via Tongsuo 8.5+ / Go 1.24+ / Rustls |
| ML-DSA 数字签名 | Via Tongsuo 8.5+ / Go 1.27 |
| X.509 / 证书体系 | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

请使用 `updatetls probe --policy gmt-tlcp` 实测主机 `/proc/crypto` 内核国密驱动与业务进程实际映射的密码库，切勿仅凭操作系统名称推断密评或后量子合规状态。

## 升级与迁移建议

国密通道优先通过 [[tongsuo]] 8.5.0+ 落地 GB/T 38636 TLCP 1.1 / RFC 8998；国际后量子入口使用 [[go-1-27]] / [[envoy]] / [[traefik]] 静态二进制；存量 [[openanolis-8]] 节点可结合业务窗口逐步演进至 Anolis OS 23。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && updatetls probe --policy gmt-tlcp --out ./anolis23-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (stock RPM) | `3.0.x` | unsupported | 默认 OpenSSL 3.0.x 无原生 FIPS 203 ML-KEM |
| OpenSSH | `9.x` | partial | 过渡态 sntrup761 KEX；需实测 KEXINIT |
| Tongsuo 8.5 / Go 1.27 | `Opt-in / Static` | default | Tongsuo 承担国密 TLCP/RFC 8998；Go 1.27 / Envoy / Traefik 承担国际 ML-KEM |

## 关联条目

- [[openanolis-8]] (related)
- [[tongsuo]] (related)
- [[openeuler-24-03-lts]] (related)
- [[openssl-3-5]] (related)
