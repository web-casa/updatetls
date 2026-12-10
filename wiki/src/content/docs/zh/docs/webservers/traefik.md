---
id: traefik
kind: webserver
status: published
topic: webservers
title: Traefik Proxy
description: 云原生 Go 反向代理与 K8s Ingress 控制器；使用 Go 1.24+ 编译的版本自动继承 `crypto/tls` 混合 ML-KEM 能力，不依赖宿主机 OpenSSL。
summary: 云原生 Go 反向代理与 K8s Ingress 控制器；使用 Go 1.24+ 编译的版本自动继承 `crypto/tls` 混合 ML-KEM 能力，不依赖宿主机 OpenSSL。
evidence: live_tested
aliases:
  - traefik
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: go-1-27
  - type: related
    target: debian-13
sources:
  - src-traefik
gotcha: "在 Traefik 动态配置中显式设置 `curvePreferences` 会覆盖 Go 默认值。UpdateTLS Lab 实测发现（Traefik v3.6.25 / Go 1.26.5）：`curvePreferences` 原生支持 `X25519MLKEM768`（含强制 PQC 拒绝经典曲线），但写入 `SecP256r1MLKEM768` 会报 `invalid CurveID` 导致路由 TLS 构建失败！"
upgradePath: 升级至 Traefik v3.6+（已在 UpdateTLS Lab 实测通过 `pqc-preferred`、`modern` 与 `pqc-required` 及动态配置热回滚）并在 `curvePreferences` 中使用 `X25519MLKEM768`。
pqcStatus: default
verificationTier: live_tested_ci
minPqcVersion: v3.3+ (compiled with Go 1.24+)
defaultEnabledVersion: v3.4+ (Go 1.24–1.27 default X25519MLKEM768)
verifyCommand: traefik version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
productFamily: traefik
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-traefik}
云原生 Go 反向代理与 K8s Ingress 控制器；使用 Go 1.24+ 编译的版本自动继承 `crypto/tls` 混合 ML-KEM 能力，不依赖宿主机 OpenSSL。已在 UpdateTLS Lab（`traefik:v3.6` / v3.6.25, Go 1.26.5）完成 `pqc-preferred`、`modern`（拒 TLS 1.2）与 `pqc-required`（拒纯经典 X25519）及文件热重载回滚实测。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `v3.3+ (compiled with Go 1.24+)` |
| 默认启用版本 | `v3.4+ (Go 1.24–1.27 default X25519MLKEM768)` |
| TLS 1.3 ML-KEM | Default (Go 1.24+) |
| ML-DSA 数字签名 | Go 1.27 builds |
| X.509 / 证书体系 | Go 1.27 builds |
| Merkle Tree 证书 (MTC) | Upstream tracking |

## 关键避坑与边界说明

在 Traefik 动态配置中显式设置 `curvePreferences`（如仅列 `X25519`/`CurveP384`）会覆盖 Go 默认值并静默移除 `X25519MLKEM768`。

## 升级与迁移建议

升级至 Traefik v3.4+（可用 `updatetls probe` 核验 Go 构建版本）并移除仅含经典曲线的 `curvePreferences`。

## 实测验证命令

```bash
traefik version && updatetls probe --target "https://127.0.0.1:443?sni=example.com"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Docker / K8s | `v3.4+ (Go 1.24+)` | default | 不依赖容器基础镜像 OpenSSL 版本 |

## 关联条目

- [[go-1-27]]（prerequisite）
- [[debian-13]]（related）
