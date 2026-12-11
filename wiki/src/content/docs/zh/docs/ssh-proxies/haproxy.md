---
id: haproxy
kind: ssh-proxy
status: published
topic: ssh-proxies
title: HAProxy
description: 高性能四/七层负载均衡，链接 OpenSSL 3.5 或 AWS-LC 时即可在前端监听协商混合 ML-KEM。
summary: 高性能四/七层负载均衡，链接 OpenSSL 3.5 或 AWS-LC 时即可在前端监听协商混合 ML-KEM。
evidence: live_tested
aliases:
  - haproxy
  - haproxy-awslc
lastReviewed: 2026-12-11
translatedFrom: 2026-12-11
upstreamCheckedAt: 2026-12-11
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: legacy-os-custom-openssl
sources:
  - src-haproxy
gotcha: 在 OpenSSL 3.0 构建版本上写入 `X25519MLKEM768` 会导致 `haproxy -c` 配置检验失败。
upgradePath: 先用 `haproxy -vv` 核对 TLS 后端版本，配置带古典回退的曲线并通过 `haproxy -c` 预检。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: 3.1+ (OpenSSL 3.5 or AWS-LC)
defaultEnabledVersion: 3.2 LTS (depends on TLS backend)
verifyCommand: haproxy -vv | grep -E "USE_OPENSSL_AWSLC|SSL library version|OpenSSL" && haproxy -c -f /etc/haproxy/haproxy.cfg
productFamily: haproxy
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-haproxy}
高性能四/七层负载均衡，链接 OpenSSL 3.5 或 AWS-LC 时即可在前端监听协商混合 ML-KEM。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.1+ (OpenSSL 3.5 or AWS-LC)` |
| 默认启用版本 | `3.2 LTS (depends on TLS backend)` |
| TLS 1.3 ML-KEM | Via OpenSSL 3.5 / AWS-LC |
| ML-DSA 数字签名 | Via TLS backend |
| X.509 / 证书体系 | Via TLS backend |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

在 OpenSSL 3.0 构建版本上写入 `X25519MLKEM768` 会导致 `haproxy -c` 配置检验失败。

## 升级与迁移建议

先用 `haproxy -vv` 核对 TLS 后端版本，配置带古典回退的曲线并通过 `haproxy -c` 预检。在 EL8 / Debian 12 / Ubuntu 24.04 等旧系统上，可通过 `SSL_INC=/opt/openssl-3.5/include SSL_LIB=/opt/openssl-3.5/lib64 ADDLIB="-Wl,-rpath,/opt/openssl-3.5/lib64"` 隔离编译绑定 OpenSSL 3.5+ 或 [[aws-lc]]（详见 [[legacy-os-custom-openssl]]）。

## 实测验证命令

```bash
haproxy -vv | grep -E "OpenSSL|AWS-LC" && haproxy -c -f /etc/haproxy/haproxy.cfg
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / RHEL 10 | `3.0+ / OpenSSL 3.5` | default | 继承 OpenSSL 3.5 混合组 |
| Ubuntu 24.04 | `2.8.5 / OpenSSL 3.0` | unsupported | 需 OpenSSL 3.5 或 AWS-LC 构建 |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[legacy-os-custom-openssl]]（related）
