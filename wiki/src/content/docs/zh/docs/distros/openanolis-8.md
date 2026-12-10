---
id: openanolis-8
kind: distro
status: published
topic: distros
title: OpenAnolis 龙蜥 Anolis OS 8
description: EL8 兼容龙蜥长周期发行版（OpenSSL 1.1.1k + OpenSSH 8.0p1 基线）：默认软件包不支持 ML-KEM 或 sntrup761，严禁直接注入后量子曲线，建议通过独立 Tongsuo 8.5+ / Go 1.27 静态网关演进或升级至 Anolis OS 23。
summary: EL8 兼容龙蜥长周期发行版（OpenSSL 1.1.1k + OpenSSH 8.0p1 基线）：默认软件包不支持 ML-KEM 或 sntrup761，严禁直接注入后量子曲线，建议通过独立 Tongsuo 8.5+ / Go 1.27 静态网关演进或升级至 Anolis OS 23。
evidence: official
aliases:
  - openanolis-8
  - anolis-8
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openanolis-23
  - type: related
    target: tongsuo
  - type: related
    target: rocky-linux-8
sources:
  - src-openanolis-8
gotcha: Anolis OS 8 默认 OpenSSL 1.1.1k 与 OpenSSH 8.0p1 均为纯经典版本，直接写入 ML-KEM 曲线或 KEX 将导致 Nginx/Apache/HAProxy/sshd 启动失败。
upgradePath: 保持系统 OpenSSL 1.1.1k 稳定，国密场景部署独立 Tongsuo 8.5+ 网关，国际后量子流量通过 Go 1.27/Caddy/Traefik/Envoy 静态二进制承接，并规划迁移至 Anolis OS 23。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: Not supported in stock OpenSSL 1.1.1k / OpenSSH 8.0p1 (use Tongsuo 8.5+ / Go 1.27 static)
defaultEnabledVersion: Not supported in stock EL8 RPMs
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --out ./anolis8-audit
---

## 后量子与国密就绪度评估

:::claim{level=official source=src-openanolis-8}
OpenAnolis 龙蜥 Anolis OS 8 兼容 EL8 生态，默认搭载 OpenSSL 1.1.1k 与 OpenSSH 8.0p1，默认系统库与 SSH 均不含后量子密钥交换算法。UpdateTLS 会在默认系统服务配置上自动触发防崩溃保护。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Not supported in stock OpenSSL 1.1.1k / OpenSSH 8.0p1` |
| 默认启用版本 | `Not supported in stock EL8 RPMs` |
| TLS 1.3 ML-KEM | Unsupported in stock OpenSSL 1.1.1k (use Go 1.27 / Envoy / Traefik) |
| ML-DSA 数字签名 | Unsupported in stock OpenSSL 1.1.1k |
| X.509 / 证书体系 | Unsupported in stock OpenSSL 1.1.1k |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

切勿在 Anolis OS 8 默认 Nginx、Apache、HAProxy 或 OpenSSH 8.0p1 配置中强制写入 `X25519MLKEM768` 或 `mlkem768x25519-sha256`。

## 升级与迁移建议

国密合规建议采用独立 [[tongsuo]] 8.5+ 网关，国际后量子流量通过零依赖 [[go-1-27]] / [[caddy]] / [[traefik]] 承接，并参考 [[rocky-linux-8]] 思路规划向 [[openanolis-23]] 升级。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && updatetls probe --out ./anolis8-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (stock RPM) | `1.1.1k` | unsupported | 经典 OpenSSL 1.1.1k；无原生 ML-KEM |
| OpenSSH | `8.0p1` | unsupported | 低于 9.0 版本，无 mlkem768 与 sntrup761 |
| Static Go 1.27 / Tongsuo 8.5 | `Standalone` | default | 纯 Go 静态二进制与独立 Tongsuo 8.5 无需升级系统 glibc 即可运行 |

## 关联条目

- [[openanolis-23]] (related)
- [[tongsuo]] (related)
- [[rocky-linux-8]] (related)
