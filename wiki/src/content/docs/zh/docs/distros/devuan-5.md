---
id: devuan-5
kind: distro
status: published
topic: distros
title: Devuan 5 (Daedalus · SysVinit)
description: OVH-PVE 真机实测（PID 1 = `init`，零 systemd）：Devuan 5 跟随 Debian 12 安全维护流（OpenSSL 3.0.22、OpenSSH 9.2p1、Nginx 1.22.1），同时验证了 UpdateTLS 对 systemd 零硬依赖。
summary: OVH-PVE 真机实测（PID 1 = `init`，零 systemd）：Devuan 5 跟随 Debian 12 安全维护流（OpenSSL 3.0.22、OpenSSH 9.2p1、Nginx 1.22.1），同时验证了 UpdateTLS 对 systemd 零硬依赖。
evidence: live_tested
aliases:
  - devuan-5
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
  - src-devuan-5
gotcha: 底层与 Debian 12 同属 OpenSSL 3.0.x 限制；重载服务需使用 `/etc/init.d/<svc> reload` 而非 `systemctl`。
upgradePath: 当前可用静态 Caddy 2.10+ 终结公网 PQC TLS，中期升级至基于 Debian 13 的 Devuan 6 (Excalibur)。
pqcStatus: partial
verificationTier: live_tested_ovh_pve
minPqcVersion: N/A (OpenSSL 3.0.22 + OpenSSH 9.2p1)
defaultEnabledVersion: Not in stock repo
verifyCommand: updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-devuan-5}
OVH-PVE 真机实测（PID 1 = `init`，零 systemd）：Devuan 5 跟随 Debian 12 安全维护流（OpenSSL 3.0.22、OpenSSH 9.2p1、Nginx 1.22.1），同时验证了 UpdateTLS 对 systemd 零硬依赖。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `N/A (OpenSSL 3.0.22 + OpenSSH 9.2p1)` |
| 默认启用版本 | `Not in stock repo` |
| TLS 1.3 ML-KEM | Unsupported in stock |
| ML-DSA 数字签名 | Unsupported |
| X.509 / 证书体系 | Unsupported |
| Merkle Tree 证书 (MTC) | Unsupported |

## 关键避坑与边界说明

底层与 Debian 12 同属 OpenSSL 3.0.x 限制；重载服务需使用 `/etc/init.d/<svc> reload` 而非 `systemctl`。

## 升级与迁移建议

当前可用静态 Caddy 2.10+ 终结公网 PQC TLS，中期升级至基于 Debian 13 的 Devuan 6 (Excalibur)。

## 实测验证命令

```bash
updatetls probe --target "https://127.0.0.1:443?sni=example.com" --target "ssh://127.0.0.1:22"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Init System (OVH-PVE) | `SysVinit (PID 1 = init)` | default | UpdateTLS 零 systemd 全链路实测通过 |
| OpenSSL (OVH-PVE) | `3.0.22` | unsupported | 仅经典 TLS 1.3 |

## 关联条目

- [[openssl-3-5]]（related）
- [[openssh]]（related）
- [[nginx]]（related）
