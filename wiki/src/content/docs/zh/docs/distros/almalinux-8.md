---
id: almalinux-8
kind: distro
status: published
topic: distros
title: AlmaLinux 8 (EL8)
description: 仍在安全维护期内（至 2029 年 5 月）的企业级 EL8 基线，默认搭载 glibc 2.28、OpenSSL 1.1.1k 与 OpenSSH 8.0p1，系统层不具备原生 NIST ML-KEM 能力。
summary: 仍在安全维护期内（至 2029 年 5 月）的企业级 EL8 基线，默认搭载 glibc 2.28、OpenSSL 1.1.1k 与 OpenSSH 8.0p1，系统层不具备原生 NIST ML-KEM 能力。
evidence: official
aliases:
  - almalinux-8
  - alma-8
lastReviewed: 2026-12-10
translatedFrom: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: almalinux-10
  - type: related
    target: legacy-os-custom-openssl
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-almalinux-8
gotcha: AlmaLinux 8 官方安全支持将持续至 2029 年 5 月，但默认 OpenSSL 1.1.1k 与 OpenSSH 8.0p1 均不支持 FIPS 203 ML-KEM，且 glibc 2.28 会导致依赖新版 glibc 的动态扫描工具无法启动。
upgradePath: 长期业务建议规划迁移至 AlmaLinux 10（原生 OpenSSL 3.5）；若暂不升级系统，可静态编译绑定 OpenSSL 3.5+ 的 Nginx（--with-openssl）或通过 Caddy 2.10+ / OpenLiteSpeed 1.8.4+ 网关卸载后量子 TLS。
pqcStatus: unsupported
verificationTier: upstream_documented
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./almalinux8-audit
---

## 后量子就绪度评估

:::claim{level=official source=src-almalinux-8}
AlmaLinux 8 官方安全支持持续至 2029 年 5 月，但其系统默认 OpenSSL 1.1.1k 与 OpenSSH 8.0p1 早于 NIST FIPS 203/204 发布，不提供原生 ML-KEM 密钥交换。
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

由于 AlmaLinux 8 仍在支持计划中，大量存量企业节点会继续服役多年。切勿强行原地替换系统级 OpenSSL 1.1.1k，否则会破坏 RPM ABI 兼容性；同时注意 glibc 2.28 环境下应选择零依赖静态工具。

## 升级与迁移建议

长期建议升级或平滑迁移至 [[almalinux-10]]（原生内置 [[openssl-3-5]] 与 [[openssh]] 9.9+/10）。

若短期内不能重装操作系统，可在不触碰系统 `/usr/lib64/libssl.so.1.1` 的前提下采用以下两条原地开启路线（完整构建脚本与符号冲突避坑见 [[legacy-os-custom-openssl]]）：
1. **自编译绑定 OpenSSL 3.5+**：[[nginx]] 使用 `--with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.6` 将 OpenSSL 3.5+ 静态打进 `/opt/nginx-pqc/sbin/nginx`；[[apache-httpd]] 则使用 `no-shared -fPIC` 静态 OpenSSL + `--enable-mods-static=ssl` 安装至 `/opt/httpd-pqc`（并用 `php-fpm` 避免同进程双 OpenSSL 崩溃）；
2. **免编译自带现代密码栈网关**：前置 [[caddy]] 2.10+、[[openlitespeed]] 1.8.4+（内置 BoringSSL）或容器化运行 Debian 13 官方镜像。

## 实测验证命令

```bash
updatetls probe --target 127.0.0.1:443 --out ./almalinux8-audit
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | 无原生 FIPS 203 ML-KEM 或 ML-DSA 支持 |
| OpenSSH | `8.0p1` | unsupported | 仅传统密钥交换（无 sntrup761 或 mlkem768） |
| Go 1.27 Static CLI | `Independent` | default | CGO_ENABLED=0 静态探针可在 glibc 2.28 无依赖运行 |

## 关联条目

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[almalinux-10]] (related)
- [[legacy-os-custom-openssl]] (related)
- [[rocky-linux-8]] (compares-with)
