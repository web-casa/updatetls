---
id: cloud-cdn-pqc-edge-to-origin
kind: guide
status: published
topic: guides
title: "云厂商 CDN 后量子 TLS 实战：边缘与源站两段配置及验证"
description: "详解 Cloudflare、AWS CloudFront/ALB 与阿里云 ESA 的后量子 TLS 边缘与回源两段独立配置、排错及验证方法。"
summary: "公网扫描检出 X25519MLKEM768 仅代表浏览器到 CDN 边缘已加密，不代表 CDN 到源站同样安全。本文详解 Cloudflare、AWS CloudFront/ALB 与阿里云 ESA 的边缘与源站两段配置与独立核验方法。"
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

## 为什么边缘已开启 ML-KEM 不代表源站安全？

:::claim{level=official source=src-cloudflare-origin-pq}
接入 CDN 或云边缘网关后，TLS 连接被拆为两段：**第一段（浏览器 → CDN 边缘节点）** 与 **第二段（CDN 边缘节点 → 业务源站）**。任何公网在线检测只能观测第一段。
:::

如果第一段已协商 `X25519MLKEM768`，而第二段源站仍停留在 Ubuntu 22.04 + OpenSSL 3.0（仅传统 `X25519`），CDN 节点到源站骨干网之间的回源密文依然面临先截获后解密（HNDL）风险。

| 链路分段 | 控制主体 | 客观验证方式 |
| --- | --- | --- |
| **第一段：客户端 → CDN 边缘** | CDN 安全策略与边缘栈 | 公网执行 `updatetls scan --host your-domain.com` |
| **第二段：CDN 边缘 → 源站** | 源站 OS / OpenSSL / Nginx / ALB | 源站本机运行 `updatetls probe` 核验监听端口 |

---

## 1. Cloudflare（边缘 + 回源）

- **客户端 → 边缘**：开启橙云代理的站点在 TLS 1.3 下默认启用混合 `X25519MLKEM768`。
- **边缘 → 源站**：将 SSL/TLS 加密模式设为 **Full** 或 **Full (Strict)**；当源站具备 TLS 1.3 + ML-KEM 能力（如 Debian 13、Ubuntu 26.04、RHEL 10、Caddy 2.9+ 或静态隔离编译的 `/opt/nginx-pqc`）时，Cloudflare 回源会自动协商后量子密钥交换。
- **典型踩坑**：老旧源站防火墙/中间盒若丢弃超过 1,460 字节的 PQC ClientHello，可能引发 525 握手失败。

```bash
# 1. 验证公网 Cloudflare 边缘协商
updatetls scan --host your-domain.com

# 2. 登录源站主机，直接核验源站 443 监听端口是否协商 X25519MLKEM768
updatetls probe --connect 127.0.0.1:443 --sni your-domain.com
```

---

## 2. AWS CloudFront 与 ALB

:::claim{level=official source=src-aws-alb-pq}
AWS CloudFront 与 ALB 底层由 AWS-LC 驱动，支持 `X25519MLKEM768` 与 `SecP256r1MLKEM768`，但存量使用 `2021-06` 策略的 ALB 监听器必须显式切换至 `-PQ-` 策略才会生效。
:::

1. **CloudFront 边缘**：确认分发安全策略启用 TLS 1.3（`TLSv1.2_2021` 及以上）。
2. **ALB / NLB 监听器**：将 HTTPS 监听器切换为 `ELBSecurityPolicy-TLS13-1-2-PQ-2025-05`（或更新的 `-PQ-` 策略）。
3. **回源策略**：CloudFront 回源协议设为 **HTTPS Only**，并在 EC2/EKS 源站独立运行 `updatetls probe`。

```bash
# 查询当前 ALB 监听器使用的安全策略
aws elbv2 describe-listeners --load-balancer-arn <alb-arn> \
  --query 'Listeners[*].{Port:Port,SslPolicy:SslPolicy}'
```

---

## 3. 阿里云 ESA

:::claim{level=official source=src-aliyun-esa-pqc}
阿里云边缘安全加速（ESA）已提供边缘 HTTPS 后量子加密（`X25519MLKEM768`）能力；回源段需结合源站 ECS/ACK 网关单独核验。
:::

- 在 ESA 控制台 SSL/TLS 配置中开启 **TLS 1.3** 与 **后量子加密** 开关；
- 先用 `updatetls scan` 验证公网边缘握手，再在源站本机运行 `updatetls probe` 确认回源端口未退化至 TLS 1.2 或传统 `X25519`。

---

## 下一步实操

- 查看主流云厂商支持进度与实测端点：[全球厂商后量子就绪度追踪](/zh/vendors/)；
- 存量旧系统（Ubuntu 22.04 / Debian 12 / RHEL 8）源站不重装升级方案：[旧系统隔离构建指南](/zh/docs/guides/legacy-os-custom-openssl/)；
- 生成带预检与回滚的源站配置：[生产级后量子配置生成器](/zh/generator/?service=nginx)。
