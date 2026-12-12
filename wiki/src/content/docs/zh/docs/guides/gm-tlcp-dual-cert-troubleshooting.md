---
id: gm-tlcp-dual-cert-troubleshooting
kind: guide
status: published
topic: guides
title: "国密 TLCP 1.1 双证书与 RFC 8998 对比及网关排错指南"
description: "系统对比 GM/T 0024 TLCP 1.1 双证书与 RFC 8998（TLS 1.3 国密套件），覆盖 Nginx-Tongsuo 常见握手排错与密评技术证据边界。"
summary: "对比 GM/T 0024 TLCP 1.1 双证书与 RFC 8998（TLS 1.3 + SM2/SM3/SM4）的核心差异，梳理 Nginx-Tongsuo / openHiTLS 常见配置排错，并明确技术自查证据与密评合规的边界。"
evidence: official
aliases:
  - tlcp-troubleshooting
  - gm-dual-cert
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-12
reviewEvery: 180
relations:
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
  - type: related
    target: openeuler-24-03-lts
sources:
  - src-gmt-tlcp-rfc8998
  - src-tongsuo
  - src-openhitls
---

## TLCP 1.1（双证书）与 RFC 8998（TLS 1.3 国密）对比

:::claim{level=official source=src-gmt-tlcp-rfc8998}
GM/T 0024 TLCP 1.1 使用协议版本 `0x0101` 并要求部署**两张独立的 SM2 证书**（签名证书 + 加密证书）；而 RFC 8998 运行在标准 **TLS 1.3**（`0x0304`）之上，采用 `TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3` 套件与单张 SM2 证书。
:::

| 维度 | TLCP 1.1 (GM/T 0024) | RFC 8998 (TLS 1.3 + 国密) |
| --- | --- | --- |
| **协议版本号** | `0x0101` | TLS 1.3 (`0x0304`) |
| **证书形态** | 双 SM2 证书（签名证 + 加密证） | 单 SM2 证书 |
| **客户端要求** | 需国密浏览器或支持 NTLS 的客户端 | 需支持 RFC 8998 的客户端/SDK |
| **与后量子结合** | 独立于 TLS 1.3 ML-KEM | Tongsuo 8.5+ 支持 `curveSM2MLKEM768` |

---

## 高频排错场景与修复方法

### 1. 签名证书与加密证书配反
- **现象**：国密客户端握手报 `handshake failure` 或 `key usage` 校验失败。
- **根因**：Nginx-Tongsuo 配置中将 `ssl_sign_certificate` 与 `ssl_enc_certificate` 对调。
- **排查命令**：
  ```bash
  tongsuo x509 -in sign.crt -noout -text | grep -A2 "Key Usage"
  tongsuo x509 -in enc.crt  -noout -text | grep -A2 "Key Usage"
  ```
  确认 `sign.crt` 包含 `Digital Signature`，`enc.crt` 包含 `Key Encipherment` / `Data Encipherment`。

### 2. 实际链接了系统标准 OpenSSL 而非 Tongsuo
- **现象**：`nginx -t` 报 `unknown directive "enable_ntls"` 或 `unknown directive "ssl_sign_certificate"`。
- **根因**：启动的二进制仍是发行版自带 Nginx，而非编译时开启 `enable-ntls` 的 Tongsuo Nginx。
- **修复**：用 `ldd $(which nginx) | grep ssl` 核验动态链接目标，并将 Tongsuo 版本独立部署在 `/opt/nginx-tongsuo` 避免污染宿主机 OpenSSL。

### 3. 普通国际浏览器访问纯 TLCP 端口报协议错误
- **现象**：Chrome / Safari / Edge 无法打开仅启用 TLCP 1.1 的 443 端口。
- **修复**：启用国密/国际自适应双协议网关（同时配置国际 RSA/ECDSA 证书与国密签名/加密双证书），或按域名/端口拆离国际与国密入口。

---

## 实测验证与合规边界说明

```bash
# 1. 使用 Tongsuo 客户端实测本机 TLCP 1.1 双证书握手
tongsuo s_client -connect 127.0.0.1:443 -enable_ntls -ntls

# 2. 离线盘点本机密码库、服务链接与配置证据
updatetls probe --format json,html
```

> **合规边界说明**：`updatetls probe` 与 `tongsuo s_client` 输出的是客观的密码学协议与配置技术自查证据，**不替代**商用密码应用安全性评估（密评 / GM/T 0054）官方测评机构的正式合规结论。

- 前往 [国密与密评工作台](/zh/gm/) 查看国密协议栈与选型对比，或打开 [配置生成器](/zh/generator/?os=openeuler-2403-lts&service=nginx) 获取 openEuler 24.03 + Nginx 双证书配置模板。
