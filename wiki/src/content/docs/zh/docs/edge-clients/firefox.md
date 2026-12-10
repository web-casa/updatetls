---
id: firefox
kind: edge-client
status: published
topic: edge-clients
title: Mozilla Firefox
description: Firefox 132+ 通过 Mozilla NSS 在 TLS 1.3 TCP 与 HTTP/3 QUIC 上默认启用 `X25519MLKEM768`。
summary: Firefox 132+ 通过 Mozilla NSS 在 TLS 1.3 TCP 与 HTTP/3 QUIC 上默认启用 `X25519MLKEM768`。
evidence: official
aliases:
  - firefox
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-firefox
gotcha: 企业代理或旧版策略配置可能剥离或降级混合 ML-KEM ClientHello 扩展。
upgradePath: 保持 Firefox ESR/正式版 >= 132，并确保服务端优先协商 X25519MLKEM768。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: Firefox 132+ (X25519MLKEM768)
defaultEnabledVersion: Firefox 132+ (NSS 3.105+)
verifyCommand: updatetls scan --host mozilla.org
productFamily: firefox
---

## 后量子就绪度评估

:::claim{level=official source=src-firefox}
Firefox 132+ 通过 Mozilla NSS 在 TLS 1.3 TCP 与 HTTP/3 QUIC 上默认启用 `X25519MLKEM768`。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Firefox 132+ (X25519MLKEM768)` |
| 默认启用版本 | `Firefox 132+ (NSS 3.105+)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | NSS 3.112+ |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | Tracking IETF PLANTS |

## 关键避坑与边界说明

企业代理或旧版策略配置可能剥离或降级混合 ML-KEM ClientHello 扩展。

## 升级与迁移建议

保持 Firefox ESR/正式版 >= 132，并确保服务端优先协商 X25519MLKEM768。

## 实测验证命令

```bash
updatetls scan --host mozilla.org
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Firefox 132+ / ESR 140+ | `NSS 3.105+` | default | 默认启用 X25519MLKEM768 |

## 关联条目

- [[openssl-3-5]]（related）
- [[boringssl]]（related）
