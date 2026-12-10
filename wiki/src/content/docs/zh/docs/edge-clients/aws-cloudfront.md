---
id: aws-cloudfront
kind: edge-client
status: published
topic: edge-clients
title: AWS CloudFront & ALB
description: 底层采用通过 FIPS 认证的 AWS-LC 密码库，AWS CloudFront 与 ALB 在选用后量子安全策略后支持 `X25519MLKEM768` 与 `SecP256r1MLKEM768`。
summary: 底层采用通过 FIPS 认证的 AWS-LC 密码库，AWS CloudFront 与 ALB 在选用后量子安全策略后支持 `X25519MLKEM768` 与 `SecP256r1MLKEM768`。
evidence: official
aliases:
  - aws-cloudfront
  - cloudfront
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
  - src-aws-cloudfront
gotcha: 存量 ALB 监听器若停留在 `ELBSecurityPolicy-TLS13-1-2-2021-06` 不会协商 ML-KEM，需切换至 `-PQ-` 安全策略。
upgradePath: 将 ALB 监听器切换为后量子安全策略，并用 `updatetls probe` 核查 VPC 后端源站。
pqcStatus: capable
verificationTier: upstream_documented
minPqcVersion: 2025 PQ Security Policies (AWS-LC)
defaultEnabledVersion: Opt-in PQ Security Policy (ALB) / Default CloudFront
verifyCommand: updatetls scan --host your-alb-domain.example.com
productFamily: aws-cloudfront
---

## 后量子就绪度评估

:::claim{level=official source=src-aws-cloudfront}
底层采用通过 FIPS 认证的 AWS-LC 密码库，AWS CloudFront 与 ALB 在选用后量子安全策略后支持 `X25519MLKEM768` 与 `SecP256r1MLKEM768`。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `2025 PQ Security Policies (AWS-LC)` |
| 默认启用版本 | `Opt-in PQ Security Policy (ALB) / Default CloudFront` |
| TLS 1.3 ML-KEM | X25519MLKEM768 & SecP256r1MLKEM768 |
| ML-DSA 数字签名 | AWS-LC ready |
| X.509 / 证书体系 | ACM tracking |
| Merkle Tree 证书 (MTC) | Tracking |

## 关键避坑与边界说明

存量 ALB 监听器若停留在 `ELBSecurityPolicy-TLS13-1-2-2021-06` 不会协商 ML-KEM，需切换至 `-PQ-` 安全策略。

## 升级与迁移建议

将 ALB 监听器切换为后量子安全策略，并用 `updatetls probe` 核查 VPC 后端源站。

## 实测验证命令

```bash
updatetls scan --host your-alb-domain.example.com
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| AWS ALB / CloudFront | `AWS-LC PQ Policy` | capable | 在监听器上启用 PQ TLS 安全策略 |

## 关联条目

- [[openssl-3-5]]（related）
- [[boringssl]]（related）
