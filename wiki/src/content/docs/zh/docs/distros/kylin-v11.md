---
id: kylin-v11
kind: distro
status: published
topic: distros
title: 银河麒麟高级服务器操作系统 V11
description: 新一代银河麒麟服务器版（Linux 6.6 + OpenSSL 3.x 基线）：商业更新渠道中 OpenSSL 具体小版本与 ML-KEM 支持情况存在差异，在主机实测确认前保守标记为待验证（unknown）。
summary: 新一代银河麒麟服务器版（Linux 6.6 + OpenSSL 3.x 基线）：商业更新渠道中 OpenSSL 具体小版本与 ML-KEM 支持情况存在差异，在主机实测确认前保守标记为待验证（unknown）。
evidence: official
aliases:
  - kylin-v11
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: kylin-v10-sp3
  - type: related
    target: openeuler-24-03-lts
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
sources:
  - src-kylin-v11
gotcha: 银河麒麟 V11 搭载 OpenSSL 3.x，但在未于具体主机执行 `openssl list -kem-algorithms` 与 `updatetls probe` 实测前，绝不假设其默认库已包含原生 ML-KEM。
upgradePath: 在目标主机执行 `updatetls probe --policy gmt-tlcp` 确认 OpenSSL/内核国密状态；国密业务推荐 Tongsuo 8.5+ / openHiTLS，国际后量子使用 Go 1.27 / Rustls 静态组件。
pqcStatus: partial
verificationTier: upstream_documented
minPqcVersion: Verify host OpenSSL 3.x build live; deterministic via Tongsuo 8.5+ / Go 1.27 / Rustls
defaultEnabledVersion: Unknown / varies by commercial update channel (verify live)
verifyCommand: cat /etc/os-release && openssl version && openssl list -kem-algorithms && updatetls probe --policy gmt-tlcp --out ./kylin-v11-audit
---

## 后量子与国密就绪度评估

:::claim{level=official source=src-kylin-v11}
银河麒麟高级服务器操作系统 V11 升级至 Linux 6.6 内核与 OpenSSL 3.x 基线，支持海光/兆芯、鲲鹏/飞腾与龙芯架构。由于商业发行版补丁渠道存在版本差异，UpdateTLS 对其系统 OpenSSL 的 ML-KEM 能力采取保守的 `unknown` 前置检查策略，要求在目标节点实测确认。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Verify host OpenSSL 3.x live; deterministic via Tongsuo 8.5+ / Go 1.27` |
| 默认启用版本 | `Unknown / varies by commercial update channel` |
| TLS 1.3 ML-KEM | Verify host OpenSSL 3.x live; deterministic via Tongsuo 8.5+ / Go 1.27 |
| ML-DSA 数字签名 | Via Tongsuo 8.5+ / openHiTLS / Go 1.27 |
| X.509 / 证书体系 | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

切勿在未确认 `openssl list -kem-algorithms` 输出前直接向系统 Nginx/Apache 注入 `X25519MLKEM768` 曲线。

## 升级与迁移建议

存量 [[kylin-v10-sp3]] 节点可平滑规划至 V11 获取 Linux 6.6 与 OpenSSL 3.x 基座；国密通道结合 [[tongsuo]] 8.5+ / [[openhitls]]，并参考 [[openeuler-24-03-lts]] 双轨实践。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && openssl list -kem-algorithms && updatetls probe --policy gmt-tlcp --out ./kylin-v11-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (V11 commercial 3.x) | `3.x (verify live)` | partial | 需在主机实测具体 OpenSSL 3.x 小版本与 ML-KEM Provider，切勿盲目假设 |
| OpenSSH | `9.x` | partial | 过渡态 sntrup761 KEX；需实测 KEXINIT |
| Tongsuo 8.5 / openHiTLS / Go 1.27 | `Opt-in / Static` | default | 跨鲲鹏/飞腾/海光/龙芯提供确定性国密与国际后量子能力 |

## 关联条目

- [[kylin-v10-sp3]] (related)
- [[openeuler-24-03-lts]] (related)
- [[tongsuo]] (related)
- [[openhitls]] (related)
