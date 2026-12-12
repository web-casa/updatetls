---
id: aws-cloudfront
kind: edge-client
status: published
topic: edge-clients
title: AWS CloudFront & ALB
description: "AWS CloudFront and ALB post-quantum TLS readiness: powered by AWS-LC with hybrid X25519MLKEM768 and SecP256r1MLKEM768 security policies."
summary: Powered by AWS-LC (FIPS-validated BoringSSL derivative), AWS CloudFront and ALB support hybrid `X25519MLKEM768` and `SecP256r1MLKEM768` when configured with post-quantum TLS policies.
evidence: official
aliases:
  - aws-cloudfront
  - cloudfront
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-aws-cloudfront
gotcha: Existing ALB listeners pinned to `ELBSecurityPolicy-TLS13-1-2-2021-06` do NOT negotiate ML-KEM until switched to a `-PQ-` security policy.
upgradePath: Switch ALB listeners to `ELBSecurityPolicy-TLS13-1-2-PQ-2025+` and audit backend VPC origins with `updatetls probe`.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 2025 PQ Security Policies (AWS-LC)
defaultEnabledVersion: Opt-in PQ Security Policy (ALB) / Default CloudFront
capabilities:
  mlKemTls: X25519MLKEM768 & SecP256r1MLKEM768
  mlDsaSig: AWS-LC ready
  x509MlDsa: ACM tracking
  mtcSupport: Tracking
verifyCommand: updatetls scan --host your-alb-domain.example.com
versionCommand: updatetls scan --host <cloudfront-domain>
identifiers:
  repology: aws-cloudfront
distroRows:
  - target: AWS ALB / CloudFront
    version: AWS-LC PQ Policy
    status: capable
    note:
      en: Select PQ TLS security policy on listener
      zh: 在监听器上启用 PQ TLS 安全策略
versionRanges:
  productFamily: aws-cloudfront
  scheme: numeric
  serviceManaged: true
  packages: []
  aliases:
    - cloudfront
    - aws-cloudfront
  rules:
    - id: cloudfront-edge-default
      min: "0"
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Supported at Edge (Requires Modern Security Policy; Verify Origin Independently)
---

## PQC readiness assessment

:::claim{level=official source=src-aws-cloudfront}
Powered by AWS-LC (FIPS-validated BoringSSL derivative), AWS CloudFront and ALB support hybrid `X25519MLKEM768` and `SecP256r1MLKEM768` when configured with post-quantum TLS policies.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `2025 PQ Security Policies (AWS-LC)` |
| Default enabled | `Opt-in PQ Security Policy (ALB) / Default CloudFront` |
| ML-KEM (TLS 1.3) | X25519MLKEM768 & SecP256r1MLKEM768 |
| ML-DSA signatures | AWS-LC ready |
| X.509 / Certificates | ACM tracking |
| Merkle Tree Certs (MTC) | Tracking |

## Key caveats & gotchas

- **Legacy ALB policies stay classical**: Existing Application Load Balancer (ALB) listeners pinned to `ELBSecurityPolicy-TLS13-1-2-2021-06` or `TLS13-1-2-Res-2021-06` do **not** negotiate ML-KEM until switched to a `-PQ-` security policy (such as `ELBSecurityPolicy-TLS13-1-2-PQ-2025-05` or newer).
- **Edge vs. VPC origin are two separate TLS handshakes**: A public scan showing `X25519MLKEM768` on a CloudFront distribution only proves **browser → CloudFront edge** encryption. CloudFront → ALB/EC2 origin TLS uses a separate connection governed by your origin TLS stack.
- **Classic Load Balancer (CLB) is excluded**: Only CloudFront, ALB, and NLB with modern TLS 1.3 PQ policies negotiate hybrid ML-KEM.

## Upgrade & migration path

1. **CloudFront distributions**: Verify the viewer certificate uses TLS 1.3 (`TLSv1.2_2021` or newer security policy) and test the public hostname with `updatetls scan`.
2. **ALB / NLB listeners**: Update HTTPS listeners to a `-PQ-` security policy (`ELBSecurityPolicy-TLS13-1-2-PQ-2025+`). Classical TLS 1.2/1.3 clients automatically fall back to `X25519` / `P-256`.
3. **Origin servers**: Run `updatetls probe` inside your EC2/ECS/EKS origin hosts to confirm the origin TLS terminator (Nginx/Envoy/OpenSSL 3.5+) also supports hybrid ML-KEM. See the [Cloud CDN Edge-to-Origin PQC Guide](/en/docs/guides/cloud-cdn-pqc-edge-to-origin/).

## Verification command

```bash
# 1. Verify public CloudFront / ALB edge negotiation
updatetls scan --host your-alb-domain.example.com

# 2. Check active ALB listener policy via AWS CLI
aws elbv2 describe-listeners --load-balancer-arn <alb-arn> \
  --query 'Listeners[*].{Port:Port,SslPolicy:SslPolicy}'
```

Expected result: `negotiatedGroup` reports `X25519MLKEM768` (or `SecP256r1MLKEM768`), while `SslPolicy` contains `-PQ-`.

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| AWS ALB / CloudFront | `AWS-LC PQ Policy` | capable | Select PQ TLS security policy on listener |

## Related entries

- [[openssl-3-5]] (related)
- [[boringssl]] (related)
