---
id: envoy
kind: webserver
status: published
topic: webservers
title: Envoy Proxy
description: 高性能 C++ 服务网格与边缘代理，静态链接 BoringSSL；可通过 `common_tls_context.tls_params.ecdh_curves` 启用 `X25519MLKEM768`。
summary: 高性能 C++ 服务网格与边缘代理，静态链接 BoringSSL；可通过 `common_tls_context.tls_params.ecdh_curves` 启用 `X25519MLKEM768`。
evidence: live_tested
aliases:
  - envoy
  - envoyproxy
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: boringssl
  - type: related
    target: debian-13
sources:
  - src-envoy
gotcha: "Istio / Envoy 控制面常默认注入 `ecdh_curves: [X25519, P-256]`，需在控制面模板中显式加入 `X25519MLKEM768`。"
upgradePath: 升级至 Envoy 1.34+ 并在 `ecdh_curves` 首位加入 `X25519MLKEM768`，随后通过实时握手验证。
pqcStatus: capable
verificationTier: live_tested_ci
minPqcVersion: 1.33+ (BoringSSL X25519MLKEM768)
defaultEnabledVersion: 1.34+ (ecdh_curves config)
verifyCommand: envoy --version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
productFamily: envoy
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-envoy}
高性能 C++ 服务网格与边缘代理，静态链接 BoringSSL；可通过 `common_tls_context.tls_params.ecdh_curves` 启用 `X25519MLKEM768`。已在 UpdateTLS Lab（`envoyproxy/envoy:v1.36-latest` / Envoy 1.36.13 BoringSSL）通过 `envoy --mode validate` 及 `pqc-preferred`、`modern`（拒 TLS 1.2）与 `pqc-required`（拒纯经典 X25519）实测。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `1.33+ (BoringSSL X25519MLKEM768)` |
| 默认启用版本 | `1.34+ (ecdh_curves config)` |
| TLS 1.3 ML-KEM | BoringSSL X25519MLKEM768 |
| ML-DSA 数字签名 | BoringSSL track |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | Upstream tracking |

## 关键避坑与边界说明

Istio / Envoy 控制面常默认注入 `ecdh_curves: [X25519, P-256]`，需在控制面模板中显式加入 `X25519MLKEM768`。

## 升级与迁移建议

升级至 Envoy 1.34+ 并在 `ecdh_curves` 首位加入 `X25519MLKEM768`，随后通过实时握手验证。

## 实测验证命令

```bash
envoy --version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Container / Istio | `1.34+ (BoringSSL)` | capable | 静态链接 BoringSSL，需检查 ecdh_curves |

## 关联条目

- [[boringssl]]（prerequisite）
- [[debian-13]]（related）
