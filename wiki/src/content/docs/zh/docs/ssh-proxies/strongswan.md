---
id: strongswan
kind: ssh-proxy
status: published
topic: ssh-proxies
title: strongSwan (IPsec IKEv2)
description: 主流 Linux IPsec VPN 守护进程，自 6.0 起原生支持 RFC 9370 IKEv2 多重密钥交换与 FIPS 203 ML-KEM（`ke1_mlkem768` / `ke1_mlkem1024`）。
summary: 主流 Linux IPsec VPN 守护进程，自 6.0 起原生支持 RFC 9370 IKEv2 多重密钥交换与 FIPS 203 ML-KEM（`ke1_mlkem768` / `ke1_mlkem1024`）。
evidence: official
aliases:
  - strongswan
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
sources:
  - src-strongswan
gotcha: IKEv2 ML-KEM 要求隧道两端均支持 RFC 9370，且需确保防火墙/NAT 允许 IKE_INTERMEDIATE 报文分片。
upgradePath: 将点对点网关升级至 strongSwan 6.0+，在 `swanctl.conf` 中配置 `ke1_mlkem768` 并实测隧道建立。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 6.0.0 (RFC 9370 IKEv2 Multi-KE + ML-KEM)
defaultEnabledVersion: Opt-in `proposals` (x25519-ke1_mlkem768)
verifyCommand: swanctl --version && swanctl --list-algs | grep -i mlkem
productFamily: strongswan
---

## 后量子就绪度评估

:::claim{level=official source=src-strongswan}
主流 Linux IPsec VPN 守护进程，自 6.0 起原生支持 RFC 9370 IKEv2 多重密钥交换与 FIPS 203 ML-KEM（`ke1_mlkem768` / `ke1_mlkem1024`）。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `6.0.0 (RFC 9370 IKEv2 Multi-KE + ML-KEM)` |
| 默认启用版本 | `Opt-in `proposals` (x25519-ke1_mlkem768)` |
| TLS 1.3 ML-KEM | IKEv2 RFC 9370 (ke1_mlkem768) |
| ML-DSA 数字签名 | 6.0+ ML-DSA (OpenSSL 3.5 / liboqs) |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | N/A (IPsec) |

## 关键避坑与边界说明

IKEv2 ML-KEM 要求隧道两端均支持 RFC 9370，且需确保防火墙/NAT 允许 IKE_INTERMEDIATE 报文分片。

## 升级与迁移建议

将点对点网关升级至 strongSwan 6.0+，在 `swanctl.conf` 中配置 `ke1_mlkem768` 并实测隧道建立。

## 实测验证命令

```bash
swanctl --version && swanctl --list-algs | grep -i mlkem
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| strongSwan 6.0+ | `6.0.x` | capable | 支持 RFC 9370 混合 IKEv2 ML-KEM |
| Debian 12 / Ubuntu 24.04 | `5.9.x` | unsupported | 无 FIPS 203 ML-KEM 插件 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
