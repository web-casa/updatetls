---
id: wolfssl
kind: library
status: published
topic: libraries
title: wolfSSL
description: 嵌入式与物联网主流 TLS 库，启用编译选项后可无需 liboqs 原生支持 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA。
summary: 嵌入式与物联网主流 TLS 库，启用编译选项后可无需 liboqs 原生支持 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA。
evidence: official
aliases:
  - wolfssl
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-wolfssl
gotcha: OpenWrt 或嵌入式固件常为节省闪存而关闭 `--enable-mlkem`，仅凭版本号无法证明已编入 PQC。
upgradePath: 启用对应编译开关重新构建并执行实时 TLS 握手验证。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 5.7.2+ (Native ML-KEM / ML-DSA)
defaultEnabledVersion: Opt-in compile flags (--enable-mlkem)
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com"
productFamily: wolfssl
---

## 后量子就绪度评估

:::claim{level=official source=src-wolfssl}
嵌入式与物联网主流 TLS 库，启用编译选项后可无需 liboqs 原生支持 FIPS 203 ML-KEM 与 FIPS 204 ML-DSA。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `5.7.2+ (Native ML-KEM / ML-DSA)` |
| 默认启用版本 | `Opt-in compile flags (--enable-mlkem)` |
| TLS 1.3 ML-KEM | Compile-time opt-in |
| ML-DSA 数字签名 | Compile-time opt-in |
| X.509 / 证书体系 | Supported with flags |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

OpenWrt 或嵌入式固件常为节省闪存而关闭 `--enable-mlkem`，仅凭版本号无法证明已编入 PQC。

## 升级与迁移建议

启用对应编译开关重新构建并执行实时 TLS 握手验证。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Embedded / OpenWrt | `5.7.2+ (custom build)` | capable | 需开启 PQC 编译参数 |
