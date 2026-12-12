---
id: cloud-cdn-pqc-edge-to-origin
kind: guide
status: published
topic: guides
title: "Cloud CDN Post-Quantum TLS: Edge vs. Origin Configuration & Verification"
description: "Configure and verify post-quantum TLS across both browser-to-edge and edge-to-origin hops on Cloudflare, AWS CloudFront/ALB, and Alibaba Cloud ESA."
summary: "Public scans showing X25519MLKEM768 behind a CDN only verify the browser-to-edge hop. This guide covers configuring and independently auditing edge and origin hops on Cloudflare, AWS CloudFront/ALB, and Alibaba Cloud ESA."
evidence: official
aliases:
  - cloud-cdn-pqc
  - edge-to-origin-pqc
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-12
reviewEvery: 180
relations:
  - type: related
    target: cloudflare-edge
  - type: related
    target: aws-cloudfront
  - type: related
    target: nginx
sources:
  - src-cloudflare-origin-pq
  - src-aws-alb-pq
  - src-aliyun-esa-pqc
---

## Why Edge PQC Does Not Prove Origin PQC

:::claim{level=official source=src-cloudflare-origin-pq}
When a website sits behind a CDN or reverse-proxy edge, TLS terminates twice: **Hop 1 (Browser → CDN Edge)** and **Hop 2 (CDN Edge → Origin Server)**. An external scanner can only observe Hop 1.
:::

If Hop 1 negotiates `X25519MLKEM768` while Hop 2 still runs OpenSSL 3.0 on Ubuntu 22.04 with classical `X25519`, traffic traversing the backbone between the CDN PoP and your origin remains vulnerable to Harvest-Now-Decrypt-Later (HNDL).

| Segment | Who Controls It | How to Verify |
| --- | --- | --- |
| **Hop 1: Client → CDN Edge** | CDN TLS policy & edge stack | Public scan via `updatetls scan --host your-domain.com` |
| **Hop 2: CDN Edge → Origin** | Origin OS / OpenSSL / Nginx / ALB policy | On-host `updatetls probe` + direct origin IP/VPC handshake |

---

## 1. Cloudflare (Edge + Origin Pull)

- **Browser → Edge**: Cloudflare enables hybrid `X25519MLKEM768` by default on proxied zones (orange cloud) for TLS 1.3 clients.
- **Edge → Origin**: Cloudflare offers `X25519MLKEM768` on origin connections when SSL/TLS mode is **Full** or **Full (Strict)** and the origin server supports TLS 1.3 + ML-KEM (e.g., Debian 13, Ubuntu 26.04, RHEL 10, Caddy 2.9+, or `/opt/nginx-pqc`).
- **Common failure mode**: Legacy origin firewalls or middleboxes dropping >1,460-byte PQC ClientHello packets can cause 525 SSL handshake errors if origin TLS termination is misconfigured.

```bash
# 1. Verify public Cloudflare edge negotiation
updatetls scan --host your-domain.com

# 2. On the origin host, verify the origin TLS listener itself negotiates X25519MLKEM768
updatetls probe --connect 127.0.0.1:443 --sni your-domain.com
```

---

## 2. AWS CloudFront & Application Load Balancer (ALB)

:::claim{level=official source=src-aws-alb-pq}
AWS CloudFront and ALB use AWS-LC to support `X25519MLKEM768` and `SecP256r1MLKEM768`, but existing ALB listeners pinned to `2021-06` policies remain classical-only until migrated to a `-PQ-` policy.
:::

1. **CloudFront Viewer TLS**: Ensure the distribution uses a modern security policy with TLS 1.3 enabled (`TLSv1.2_2021` or newer).
2. **ALB / NLB Listeners**: Switch HTTPS listeners to `ELBSecurityPolicy-TLS13-1-2-PQ-2025-05` (or newer `-PQ-` policy).
3. **Origin Protocol Policy**: Set CloudFront origin protocol policy to **HTTPS Only** with TLS 1.2/1.3, and audit EC2/EKS origin listeners independently.

```bash
# Inspect active ALB listener TLS policies
aws elbv2 describe-listeners --load-balancer-arn <alb-arn> \
  --query 'Listeners[*].{Port:Port,SslPolicy:SslPolicy}'
```

---

## 3. Alibaba Cloud ESA

:::claim{level=official source=src-aliyun-esa-pqc}
Alibaba Cloud Edge Security Acceleration (ESA) provides configurable post-quantum TLS key exchange (`X25519MLKEM768`) for edge HTTPS listeners; origin-pull encryption must be verified separately on your origin servers.
:::

- Enable **TLS 1.3** and **Post-Quantum Encryption** in the ESA console SSL/TLS settings for the target site.
- Verify public edge negotiation with `updatetls scan`, then audit your ECS/ACK origin ingress with `updatetls probe` so Hop 2 is not silently downgraded to TLS 1.2 or classical `X25519`.

---

## Next Steps

- Compare live vendor PQC readiness in the [Global PQC Vendor Tracker](/en/vendors/).
- Need to upgrade an older origin OS (Ubuntu 22.04 / Debian 12 / RHEL 8) without an OS reinstall? Follow the [Legacy OS Custom OpenSSL Guide](/en/docs/guides/legacy-os-custom-openssl/).
- Generate origin-ready TLS configs with preflight checks in the [Production Config Generator](/en/generator/?service=nginx).
