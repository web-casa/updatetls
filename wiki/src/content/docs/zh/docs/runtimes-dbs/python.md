---
id: python
kind: runtime-db
status: published
topic: runtimes-dbs
title: Python (ssl / cryptography)
description: Python 标准库 `ssl` 模块链接宿主机/pyenv 的 OpenSSL，而 `pyca/cryptography` 二进制 Wheel 通常自带独立的 OpenSSL/Rust 构建。
summary: Python 标准库 `ssl` 模块链接宿主机/pyenv 的 OpenSSL，而 `pyca/cryptography` 二进制 Wheel 通常自带独立的 OpenSSL/Rust 构建。
evidence: live_tested
aliases:
  - python
  - python3
  - cpython
lastReviewed: 2026-12-12
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-python
gotcha: 官方安装包或容器镜像中的 Python 可能绑定 OpenSSL 3.0；务必用 `import ssl; print(ssl.OPENSSL_VERSION)` 实测而非猜测。
upgradePath: 在 OpenSSL 3.5+/4.1 发行版上运行 Python，并清理代码中硬编码的 `set_ecdh_curve`。
pqcStatus: capable
verificationTier: live_tested_ovh_pve
minPqcVersion: Python linked to OpenSSL 3.5+ (or cryptography 45+)
defaultEnabledVersion: Inherits linked OpenSSL 3.5+
verifyCommand: python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
productFamily: python
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-python}
Python 标准库 `ssl` 模块链接宿主机/pyenv 的 OpenSSL，而 `pyca/cryptography` 二进制 Wheel 通常自带独立的 OpenSSL/Rust 构建。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `Python linked to OpenSSL 3.5+ (or cryptography 45+)` |
| 默认启用版本 | `Inherits linked OpenSSL 3.5+` |
| TLS 1.3 ML-KEM | Via linked OpenSSL 3.5+ |
| ML-DSA 数字签名 | cryptography / OpenSSL 3.5+ |
| X.509 / 证书体系 | Tracking upstream |
| Merkle Tree 证书 (MTC) | Not yet verified |

## 关键避坑与边界说明

官方安装包或容器镜像中的 Python 可能绑定 OpenSSL 3.0；务必用 `import ssl; print(ssl.OPENSSL_VERSION)` 实测而非猜测。

## 升级与迁移建议

在 OpenSSL 3.5+/4.1 发行版上运行 Python，并清理代码中硬编码的 `set_ecdh_curve`。

## 实测验证命令

```bash
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / Fedora 44 | `Python 3.13/3.14 + OpenSSL 3.5` | default | ssl 模块自动继承 OpenSSL 3.5 ML-KEM |
| Debian 12 / Ubuntu 24.04 | `Python 3.11/3.12 + OpenSSL 3.0` | unsupported | 仅经典 TLS |

## 关联条目

- [[openssl-3-5]]（prerequisite）
- [[debian-13]]（related）

## OVH-PVE 真机实测记录（2026-12-12）

在 Debian 13（`CT 252`，`Python 3.13.5 | OpenSSL 3.5.10`）实测：`ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` 启用 TLS 1.3 后开箱直接协商 **`X25519MLKEM768`**（`TLS_AES_256_GCM_SHA384`）。
