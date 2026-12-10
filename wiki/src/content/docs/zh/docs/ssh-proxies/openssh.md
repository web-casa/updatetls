---
id: openssh
kind: ssh-proxy
status: published
topic: ssh-proxies
title: OpenSSH
description: OpenSSH 10.0 将 NIST ML-KEM-768 混合密钥交换（`mlkem768x25519-sha256`）设为默认算法，直接防 HNDL 窃听。
summary: OpenSSH 10.0 将 NIST ML-KEM-768 混合密钥交换（`mlkem768x25519-sha256`）设为默认算法，直接防 HNDL 窃听。
evidence: live_tested
aliases:
  - openssh
  - sshd
  - ssh
  - openssh-server
lastReviewed: 2026-12-01
translatedFrom: 2026-12-01
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: debian-13
  - type: related
    target: ubuntu-24-04
sources:
  - src-openssh
gotcha: 1) `ssh -Q kex` 仅代表客户端能力，不等于 `sshd` 运行配置；2) CIS/Ansible 基线常写死古典 KEX 覆盖默认值；重载 sshd 前务必保持一个现有 SSH 会话防失联。
upgradePath: 使用 `sudo sshd -T | grep -i kexalgorithms` 核对服务端真实配置，改后先跑 `sudo sshd -t` 校验。
pqcStatus: default
verificationTier: live_tested_ovh_pve
minPqcVersion: "9.9"
defaultEnabledVersion: 10.0 (mlkem768x25519-sha256 default)
verifyCommand: sudo sshd -T | grep -i "^kexalgorithms"
productFamily: openssh
---

## 后量子就绪度评估

:::claim{level=live_tested source=src-openssh}
OpenSSH 10.0 将 NIST ML-KEM-768 混合密钥交换（`mlkem768x25519-sha256`）设为默认算法，直接防 HNDL 窃听。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `9.9` |
| 默认启用版本 | `10.0 (mlkem768x25519-sha256 default)` |
| TLS 1.3 ML-KEM | SSH KEX: mlkem768x25519-sha256 |
| ML-DSA 数字签名 | Pending IETF PQ host keys |
| X.509 / 证书体系 | N/A |
| Merkle Tree 证书 (MTC) | N/A |

## 关键避坑与边界说明

1) `ssh -Q kex` 仅代表客户端能力，不等于 `sshd` 运行配置；2) CIS/Ansible 基线常写死古典 KEX 覆盖默认值；重载 sshd 前务必保持一个现有 SSH 会话防失联。

## 升级与迁移建议

使用 `sudo sshd -T | grep -i kexalgorithms` 核对服务端真实配置，改后先跑 `sudo sshd -t` 校验。

## 实测验证命令

```bash
sudo sshd -T | grep -i "^kexalgorithms"
```

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `10.0p2 / 10.2p1` | default | 默认优先 ML-KEM-768 |
| Ubuntu 24.04 / Debian 12 | `9.6p1 / 9.2p1` | partial | 仅支持 sntrup761 非 NIST 混合 |

## 关联条目

- [[debian-13]]（related）
- [[ubuntu-24-04]]（related）
