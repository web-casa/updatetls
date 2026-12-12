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

- **存量 ALB 安全策略默认仍为传统协商**：停留在 `ELBSecurityPolicy-TLS13-1-2-2021-06` 或 `TLS13-1-2-Res-2021-06` 的 ALB 监听器**不会**协商 ML-KEM，必须显式切换至含 `-PQ-` 的安全策略（如 `ELBSecurityPolicy-TLS13-1-2-PQ-2025-05` 及更新策略）。
- **边缘与回源是两段独立握手**：公网检测 CloudFront 域名显示 `X25519MLKEM768` 仅证明「浏览器 → CloudFront 边缘」已启用后量子；「CloudFront → ALB/EC2 源站」取决于源站侧的密码库与 TLS 配置。
- **传统 CLB 不支持**：仅 CloudFront、ALB 与支持 TLS 1.3 PQ 策略的 NLB 可启用混合 ML-KEM。

## 升级与迁移建议

1. **CloudFront 分发**：确认安全策略启用了 TLS 1.3（`TLSv1.2_2021` 及以上），并用 `updatetls scan` 实测公网边缘握手。
2. **ALB / NLB 监听器**：切换至 `-PQ-` 后量子安全策略，旧版 TLS 1.2/1.3 客户端会自动无感回退至 `X25519` / `P-256`。
3. **VPC 源站独立核验**：在 EC2/ECS/EKS 源站本机运行 `updatetls probe` 核对回源 TLS 能力，详见 [云厂商边缘→源站后量子实战指南](/zh/docs/guides/cloud-cdn-pqc-edge-to-origin/)。

## 实测验证命令

```bash
# 1. 实测公网 CloudFront / ALB 边缘握手
updatetls scan --host your-alb-domain.example.com

# 2. 核对 ALB 监听器当前安全策略
aws elbv2 describe-listeners --load-balancer-arn <alb-arn> \
  --query 'Listeners[*].{Port:Port,SslPolicy:SslPolicy}'
```

预期结果：`negotiatedGroup` 返回 `X25519MLKEM768`（或 `SecP256r1MLKEM768`），且 `SslPolicy` 包含 `-PQ-`。

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| AWS ALB / CloudFront | `AWS-LC PQ Policy` | capable | 在监听器上启用 PQ TLS 安全策略 |

## 关联条目

- [[openssl-3-5]]（related）
- [[boringssl]]（related）
