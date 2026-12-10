---
id: rustls
kind: library
status: published
topic: libraries
title: Rustls
description: Rust 内存安全 TLS 协议栈，自 0.23.27 起搭配 `aws-lc-rs` 默认启用 X25519MLKEM768。
summary: Rust 内存安全 TLS 协议栈，自 0.23.27 起搭配 `aws-lc-rs` 默认启用 X25519MLKEM768。
evidence: official
aliases:
  - rustls
lastReviewed: 2026-12-03
translatedFrom: 2026-12-03
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: aws-lc
sources:
  - src-rustls
gotcha: 在 Cargo.toml 里关闭默认特性改用 `ring` 会静默失去 ML-KEM 支持，且编译期无任何警告。
upgradePath: 核查 Cargo.lock 确保使用 `rustls >= 0.23.27` + `aws-lc-rs` 并实测协商结果。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: 0.23.22
defaultEnabledVersion: 0.23.27 (with aws-lc-rs)
verifyCommand: cargo tree -p rustls
productFamily: rustls
---

## 后量子就绪度评估

:::claim{level=official source=src-rustls}
Rust 内存安全 TLS 协议栈，自 0.23.27 起搭配 `aws-lc-rs` 默认启用 X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `0.23.22` |
| 默认启用版本 | `0.23.27 (with aws-lc-rs)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | Via provider |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

在 Cargo.toml 里关闭默认特性改用 `ring` 会静默失去 ML-KEM 支持，且编译期无任何警告。

## 升级与迁移建议

核查 Cargo.lock 确保使用 `rustls >= 0.23.27` + `aws-lc-rs` 并实测协商结果。

## 实测验证命令

```bash
cargo tree -p rustls
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| rustls + aws-lc-rs | `0.23.27+` | default | 默认优先 X25519MLKEM768 |
| rustls + ring | `0.17.x` | unsupported | 仅古典曲线 |

## 关联条目

- [[aws-lc]]（prerequisite）
