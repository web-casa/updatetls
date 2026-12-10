---
id: aws-lc
kind: library
status: published
topic: libraries
title: AWS-LC
description: AWS 主导的现代密码库，是 CloudFront、ALB 以及 Rustls 默认 `aws-lc-rs` 后端的底层实现。
summary: AWS 主导的现代密码库，是 CloudFront、ALB 以及 Rustls 默认 `aws-lc-rs` 后端的底层实现。
evidence: official
aliases:
  - aws-lc
  - aws-lc-rs
  - aws-lc-sys
lastReviewed: 2026-12-01
translatedFrom: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-aws-lc
gotcha: 交叉编译 `aws-lc-sys` 到 `aarch64-unknown-linux-musl` 易遇到 linker/头文件坑，建议用 `cross` 并避免 `opt-level="s/z"`。
upgradePath: 保持 `aws-lc-rs` 更新，避免在 Rustls 中切回不支持 ML-KEM 的 `ring`。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: 1.38.0
defaultEnabledVersion: 1.46.0+
verifyCommand: cargo tree | grep -E "rustls|aws-lc"
productFamily: aws-lc
---

## 后量子就绪度评估

:::claim{level=official source=src-aws-lc}
AWS 主导的现代密码库，是 CloudFront、ALB 以及 Rustls 默认 `aws-lc-rs` 后端的底层实现。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `1.38.0` |
| 默认启用版本 | `1.46.0+` |
| TLS 1.3 ML-KEM | X25519MLKEM768, SecP256r1MLKEM768 |
| ML-DSA 数字签名 | ML-DSA-44/65/87 |
| X.509 / 证书体系 | Supported |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

交叉编译 `aws-lc-sys` 到 `aarch64-unknown-linux-musl` 易遇到 linker/头文件坑，建议用 `cross` 并避免 `opt-level="s/z"`。

## 升级与迁移建议

保持 `aws-lc-rs` 更新，避免在 Rustls 中切回不支持 ML-KEM 的 `ring`。

## 实测验证命令

```bash
cargo tree | grep -E "rustls|aws-lc"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| crates.io (aws-lc-rs) | `1.12+` | default | Rustls 默认 PQC 提供者 |
