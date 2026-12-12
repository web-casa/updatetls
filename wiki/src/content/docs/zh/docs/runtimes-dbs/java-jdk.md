---
id: java-jdk
kind: runtime-db
status: published
topic: runtimes-dbs
title: OpenJDK / Java (JSSE)
description: OpenJDK 24 引入纯 Java 实现的 FIPS 203 ML-KEM（JEP 496）与 FIPS 204 ML-DSA（JEP 497），JDK 25 LTS+ 在 SunJSSE TLS 1.3 中原生启用 `X25519MLKEM768`，不依赖宿主机 OpenSSL。
summary: OpenJDK 24 引入纯 Java 实现的 FIPS 203 ML-KEM（JEP 496）与 FIPS 204 ML-DSA（JEP 497），JDK 25 LTS+ 在 SunJSSE TLS 1.3 中原生启用 `X25519MLKEM768`，不依赖宿主机 OpenSSL。
evidence: live_tested
aliases:
  - java-jdk
  - java
  - jdk
  - openjdk
lastReviewed: 2026-12-12
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: debian-13
sources:
  - src-java-jdk
gotcha: JDK 17 / JDK 21 LTS 原生 SunJSSE 不含 ML-KEM；此外 JVM 启动参数 `-Djdk.tls.namedGroups` 若写死经典组也会屏蔽 ML-KEM。
upgradePath: 升级至 JDK 25 LTS+ 并清理 `-Djdk.tls.namedGroups` 经典锁定，或在反向代理层终结 PQC TLS。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: JDK 24 (JEP 496/497 ML-KEM & ML-DSA) / JDK 25+ TLS
defaultEnabledVersion: JDK 25 LTS / 26 (X25519MLKEM768 in SunJSSE)
verifyCommand: java -version && updatetls probe --target "https://127.0.0.1:8443?sni=example.com"
productFamily: java-jdk
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-java-jdk}
OpenJDK 24 引入纯 Java 实现的 FIPS 203 ML-KEM（JEP 496）与 FIPS 204 ML-DSA（JEP 497），JDK 25 LTS+ 在 SunJSSE TLS 1.3 中原生启用 `X25519MLKEM768`，不依赖宿主机 OpenSSL。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `JDK 24 (JEP 496/497 ML-KEM & ML-DSA) / JDK 25+ TLS` |
| 默认启用版本 | `JDK 25 LTS / 26 (X25519MLKEM768 in SunJSSE)` |
| TLS 1.3 ML-KEM | JDK 25+ SunJSSE (X25519MLKEM768) |
| ML-DSA 数字签名 | JEP 497 (JDK 24+) |
| X.509 / 证书体系 | JDK 25+ |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

JDK 17 / JDK 21 LTS 原生 SunJSSE 不含 ML-KEM；此外 JVM 启动参数 `-Djdk.tls.namedGroups` 若写死经典组也会屏蔽 ML-KEM。

## 升级与迁移建议

升级至 JDK 25 LTS+ 并清理 `-Djdk.tls.namedGroups` 经典锁定，或在反向代理层终结 PQC TLS。

## 实测验证命令

```bash
java -version && updatetls probe --target "https://127.0.0.1:8443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenJDK 25 LTS / 26 | `25+` | default | SunJSSE 纯 Java 支持 ML-KEM 与 ML-DSA |
| OpenJDK 17 / 21 LTS | `17 / 21` | unsupported | 需升级或前置 TLS 代理 |

## 关联条目

- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-12）

在 Ubuntu 26.04 LTS（`CT 257`，`OpenJDK 25.0.5.1` 纯 Java SunJSSE，不依赖宿主机 OpenSSL）实测：`SSLContext.getInstance("TLSv1.3")` 开箱协商 **`X25519MLKEM768`**，P50 延迟 **1.44 ms**（4 并发 **1,061 次握手/秒**，详见 [性能基准](/zh/benchmarks/)）。
