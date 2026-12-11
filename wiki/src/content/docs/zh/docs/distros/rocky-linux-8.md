---
id: rocky-linux-8
kind: distro
status: published
topic: distros
title: Rocky Linux 8 (EL8)
description: 企业生产环境广泛服役的 EL8 基线，配备 glibc 2.28、内核 4.18 与 OpenSSL 1.1.1k，系统 crypto-policies 不支持 NIST ML-KEM。
summary: 企业生产环境广泛服役的 EL8 基线，配备 glibc 2.28、内核 4.18 与 OpenSSL 1.1.1k，系统 crypto-policies 不支持 NIST ML-KEM。
evidence: official
aliases:
  - rocky-linux-8
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: nginx
sources:
  - src-rocky-linux-8
gotcha: glibc 2.28 极老，多数新编译的动态工具无法启动；UpdateTLS 提供零 glibc 的 Go 1.27 静态二进制，可直接核验 EL8 上的容器或前置反代。
upgradePath: 长期规划升级至 Rocky Linux 10（OpenSSL 3.5），短期可通过 Caddy 2.10+ 或新版 Envoy 终结公网 TLS。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./el8-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-rocky-linux-8}
企业生产环境广泛服役的 EL8 基线，配备 glibc 2.28、内核 4.18 与 OpenSSL 1.1.1k，系统 crypto-policies 不支持 NIST ML-KEM。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 1.1.1k)` |
| 默认启用版本 | `Not supported` |
| TLS 1.3 ML-KEM | Unsupported |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

glibc 2.28 极老，多数新编译的动态工具无法启动；UpdateTLS 提供零 glibc 的 Go 1.27 静态二进制，可直接核验 EL8 上的容器或前置反代。

## 升级与迁移建议

长期规划升级至 Rocky Linux 10（OpenSSL 3.5）；若暂不升级系统，可使用 `--with-openssl` 将 OpenSSL 3.5+ 静态编译进 Nginx（完整构建脚本见 [[legacy-os-custom-openssl]]），或前置 Caddy 2.10+ / OpenLiteSpeed 1.8.4+ 终结公网 TLS。

## 实测验证命令

```bash
updatetls probe --target 127.0.0.1:443 --out ./el8-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | 无 FIPS 203 ML-KEM 支持 |
| glibc / Kernel | `2.28 / 4.18` | capable | 可直接运行 Go 1.27 静态探针 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
- [[legacy-os-custom-openssl]]（related）
