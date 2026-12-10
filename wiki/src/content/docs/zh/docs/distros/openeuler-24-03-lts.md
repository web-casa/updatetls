---
id: openeuler-24-03-lts
kind: distro
status: published
topic: distros
title: openEuler 24.03 LTS
description: 政企信创主力 4 年长周期版本（维护至 2028 年 5 月）：GA/SP1–SP3 默认 OpenSSL 3.0.12 不含原生 ML-KEM，SP4 更新仓库已引入 OpenSSL 3.5 软件包，同时具备完善的国密（Tongsuo / openHiTLS）生态。
summary: 政企信创主力 4 年长周期版本（维护至 2028 年 5 月）：GA/SP1–SP3 默认 OpenSSL 3.0.12 不含原生 ML-KEM，SP4 更新仓库已引入 OpenSSL 3.5 软件包，同时具备完善的国密（Tongsuo / openHiTLS）生态。
evidence: official
aliases:
  - openeuler-24-03-lts
  - openeuler-24-03
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-25-03
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
  - type: related
    target: openssl-3-5
sources:
  - src-openeuler-24-03-lts
gotcha: openEuler 24.03 LTS 的后量子能力随服务包（SP）变化：GA 与 SP1–SP3 默认 OpenSSL 3.0.12 不含原生 ML-KEM，而 SP4 更新仓库已提供 OpenSSL 3.5 软件包，务必在主机上实测 Provider 与策略，并严格区分“国密合规”与“抗量子能力”。
upgradePath: 保持系统库稳定，按需部署 Tongsuo 8.5+ 或 openHiTLS 实现国密与 SM2-ML-KEM 混合能力；国际标准后量子业务优先采用 Go 1.24+/Rustls 静态二进制或跟踪后续搭载 OpenSSL 3.5+ 的 LTS 版本。
pqcStatus: partial
verificationTier: upstream_documented
minPqcVersion: Via Tongsuo 8.5+ / Go 1.24+ / Rustls (stock OpenSSL 3.0.12 has no native ML-KEM)
defaultEnabledVersion: Not default in stock OpenSSL 3.0.12
verifyCommand: cat /etc/os-release && openssl version && updatetls probe --out ./openeuler2403-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-openeuler-24-03-lts}
openEuler 24.03 LTS 官方维护至 2028 年 5 月，是政企生产主力 LTS 发行版。GA 及 SP1–SP3 默认 OpenSSL 3.0.12 不包含原生 FIPS 203 ML-KEM，而 SP4 更新仓库已提供 OpenSSL 3.5 软件包；OpenSSH 9.6+ 提供过渡态 `sntrup761` KEX，且在鲲鹏 ARM64 与 x86_64 上均可平滑运行 Tongsuo 8.5+、openHiTLS 与 Go 1.27 静态工具链。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Via Tongsuo 8.5+ / Go 1.24+ / Rustls` |
| 默认启用版本 | `Not default in stock OpenSSL 3.0.12` |
| TLS 1.3 ML-KEM | Via Tongsuo 8.5+ / Go 1.24+ / Rustls |
| ML-DSA 数字签名 | Via Tongsuo 8.5+ / openHiTLS / Go 1.27 |
| X.509 / 证书体系 | Via Tongsuo 8.5+ / Go 1.27 |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

切勿将国密算法（SM2/SM3/SM4/TLCP）等同于抗量子安全：传统 SM2 椭圆曲线同样受 Shor 算法威胁。在 openEuler 24.03 LTS 上应将“国密合规”与“后量子就绪度”拆开独立评估。

## 升级与迁移建议

国密与混合抗量子路线建议使用 [[tongsuo]] 8.5.0+ 或 [[openhitls]]（支持 `curveSM2MLKEM768`）；国际标准后量子路线推荐直接采用 [[go-1-27]] / [[rustls]] 静态服务，并关注 [[openeuler-25-03]] 与下一代内置 [[openssl-3-5]] 的 LTS 演进。

## 实测验证命令

```bash
cat /etc/os-release && openssl version && updatetls probe --out ./openeuler2403-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL (GA / SP1–SP3) | `3.0.12` | unsupported | GA 至 SP3 默认 RPM 无原生 FIPS 203 ML-KEM |
| OpenSSL (24.03 LTS SP4) | `3.5.x (update repo)` | capable | SP4 更新仓库已提供 OpenSSL 3.5 软件包；需实测 Provider 与策略生效情况 |
| OpenSSH | `9.6p1+` | partial | 过渡态 sntrup761 KEX；需实测 KEXINIT |
| Tongsuo 8.5 / Go 1.27 | `Opt-in / Static` | default | 支持国密（TLCP 1.1 / RFC 8998）与后量子双轨能力 |

## 关联条目

- [[openeuler-25-03]] (related)
- [[tongsuo]] (related)
- [[openhitls]] (related)
- [[openssl-3-5]] (related)
