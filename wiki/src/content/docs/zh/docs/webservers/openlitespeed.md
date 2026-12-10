---
id: openlitespeed
kind: webserver
status: published
topic: webservers
title: OpenLiteSpeed
description: 静态内嵌私有 BoringSSL，与宿主机系统 OpenSSL 版本完全无关。
summary: 静态内嵌私有 BoringSSL，与宿主机系统 OpenSSL 版本完全无关。
evidence: official
aliases:
  - openlitespeed
  - ols
  - litespeed
lastReviewed: 2026-12-04
translatedFrom: 2026-12-04
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: boringssl
  - type: related
    target: debian-13
sources:
  - src-openlitespeed
gotcha: 把系统升级到 Debian 13 / OpenSSL 3.5 对 OpenLiteSpeed 毫无影响，必须对 443 端口执行实测握手。
upgradePath: 直接从官方源升级 OpenLiteSpeed 至 >= 1.8.4，并用 `updatetls probe --target` 实测确认。
pqcStatus: partial
verificationTier: upstream_documented
minPqcVersion: 1.8.3+ (Bundled BoringSSL)
defaultEnabledVersion: 1.8.4+
verifyCommand: /usr/local/lsws/bin/openlitespeed -v && updatetls probe --target 127.0.0.1:443
productFamily: openlitespeed
---

## 后量子就绪度评估

:::claim{level=official source=src-openlitespeed}
静态内嵌私有 BoringSSL，与宿主机系统 OpenSSL 版本完全无关。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `1.8.3+ (Bundled BoringSSL)` |
| 默认启用版本 | `1.8.4+` |
| TLS 1.3 ML-KEM | Via bundled BoringSSL |
| ML-DSA 数字签名 | Depends on BoringSSL build |
| X.509 / 证书体系 | Depends on build |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

把系统升级到 Debian 13 / OpenSSL 3.5 对 OpenLiteSpeed 毫无影响，必须对 443 端口执行实测握手。

## 升级与迁移建议

直接从官方源升级 OpenLiteSpeed 至 >= 1.8.4，并用 `updatetls probe --target` 实测确认。

## 实测验证命令

```bash
/usr/local/lsws/bin/openlitespeed -v && updatetls probe --target 127.0.0.1:443
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| LiteSpeed Official Repo | `1.8.4+` | capable | 请实测确认 0x11EC 协商生效 |
| 1.7.x / 1.8.1 | `Older BoringSSL` | unsupported | 早于标准化 ML-KEM 码点 |

## 关联条目

- [[boringssl]]（prerequisite）
- [[debian-13]]（related）
