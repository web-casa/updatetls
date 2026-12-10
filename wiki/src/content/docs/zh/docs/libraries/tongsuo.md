---
id: tongsuo
kind: library
status: published
topic: libraries
title: Tongsuo (铜锁 · GM/T + PQC)
description: 开源密码学基础库（原 BabaSSL）。Tongsuo 8.5.0 底层已迁移至 OpenSSL 3.5.4，经 UpdateTLS 实编实测验证支持 GB/T 38636 TLCP 1.1 双证书、IETF RFC 8998（TLS_SM4_GCM_SM3 + curveSM2）以及原生混合后量子 curveSM2MLKEM768 / X25519MLKE
summary: 开源密码学基础库（原 BabaSSL）。Tongsuo 8.5.0 底层已迁移至 OpenSSL 3.5.4，经 UpdateTLS 实编实测验证支持 GB/T 38636 TLCP 1.1 双证书、IETF RFC 8998（TLS_SM4_GCM_SM3 + curveSM2）以及原生混合后量子 curveSM2MLKEM768 / X25519MLKEM768。
evidence: live_tested
aliases:
  - tongsuo
  - babassl
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openeuler-25-03
  - type: compares-with
    target: openhitls
  - type: compares-with
    target: gmssl
sources:
  - src-tongsuo
gotcha: Tongsuo 8.5.0 的 RFC 8998 严格模式（`enable_sm_tls13_strict`）限定仅使用 `curveSM2` 并拒绝 `curveSM2MLKEM768`；非严格 TLS 1.3 模式可实测协商 `TLS_SM4_GCM_SM3 + curveSM2MLKEM768`（属 Tongsuo 国密混合后量子组合，非严格 RFC 8998 或 NIST IR 8547 合规）。
upgradePath: 使用 `./config --prefix=/opt/tongsuo --libdir=lib enable-ntls no-tests` 编译 Tongsuo 8.5.0，并通过 `scripts/build-tongsuo.sh --install-tongsuo --test` 或 `Dockerfile.tongsuo` 执行三轨实测验证。
pqcStatus: capable
verificationTier: live_tested_ci
minPqcVersion: 8.5.0 (OpenSSL 3.5.4 base · ML-KEM / curveSM2MLKEM768 / ML-DSA)
defaultEnabledVersion: 8.5.0 (`enable-ntls` for TLCP; TLS 1.3 ML-KEM & curveSM2MLKEM768 native)
verifyCommand: /opt/tongsuo/bin/openssl version -a && updatetls-tongsuo tlcp-probe --target 127.0.0.1:443 --mode all --ca-file ca.pem
productFamily: tongsuo
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-tongsuo}
开源密码学基础库（原 BabaSSL）。Tongsuo 8.5.0 底层已迁移至 OpenSSL 3.5.4，经 UpdateTLS 实编实测验证支持 GB/T 38636 TLCP 1.1 双证书、IETF RFC 8998（TLS_SM4_GCM_SM3 + curveSM2）以及原生混合后量子 curveSM2MLKEM768 / X25519MLKEM768。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `8.5.0 (OpenSSL 3.5.4 base · ML-KEM / curveSM2MLKEM768 / ML-DSA)` |
| 默认启用版本 | `8.5.0 (`enable-ntls` for TLCP; TLS 1.3 ML-KEM & curveSM2MLKEM768 native)` |
| TLS 1.3 ML-KEM | Live-verified X25519MLKEM768 & curveSM2MLKEM768 (8.5.0) |
| ML-DSA 数字签名 | Native ML-DSA & SLH-DSA (8.5.0 / OpenSSL 3.5.4 base) |
| X.509 / 证书体系 | Dual-cert TLCP 1.1 + RFC 8998 + ML-DSA |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

Tongsuo 8.5.0 的 RFC 8998 严格模式（`enable_sm_tls13_strict`）限定仅使用 `curveSM2` 并拒绝 `curveSM2MLKEM768`；非严格 TLS 1.3 模式可实测协商 `TLS_SM4_GCM_SM3 + curveSM2MLKEM768`（属 Tongsuo 国密混合后量子组合，非严格 RFC 8998 或 NIST IR 8547 合规）。

## 升级与迁移建议

使用 `./config --prefix=/opt/tongsuo --libdir=lib enable-ntls no-tests` 编译 Tongsuo 8.5.0，并通过 `scripts/build-tongsuo.sh --install-tongsuo --test` 或 `Dockerfile.tongsuo` 执行三轨实测验证。

## 实测验证命令

```bash
/opt/tongsuo/bin/openssl version -a && updatetls-tongsuo tlcp-probe --target 127.0.0.1:443 --mode all --ca-file ca.pem
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Tongsuo 8.5.0 (OpenSSL 3.5.4 base) | `8.5.0 (commit 80cfbe3)` | capable | UpdateTLS CGO 真机/容器实测通过：TLCP 1.1 独立双证书验签、RFC 8998 严格模式（SM4+curveSM2）及 TLS 1.3 SM4/AES + curveSM2MLKEM768 混合握手。 |

## 关联条目

- [[openeuler-25-03]]（related）
- [[openhitls]]（compares-with）
- [[gmssl]]（compares-with）
