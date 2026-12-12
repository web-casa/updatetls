---
id: nss
kind: library
status: published
topic: libraries
title: Mozilla NSS
description: Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
summary: Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
evidence: official
aliases:
  - nss
  - mozilla-nss
  - libnss3
lastReviewed: 2026-12-09
translatedFrom: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-nss
gotcha: 在 RHEL/Rocky/Fedora 上系统 NSS 受 `/etc/crypto-policies/back-ends/nss.config` 控制，策略限制会覆盖库默认能力。
upgradePath: 保持 NSS >= 3.107 并检查 `crypto-policies` 后端配置。
pqcStatus: default
verificationTier: upstream_documented
minPqcVersion: 3.105+ (X25519MLKEM768)
defaultEnabledVersion: 3.107+ (Firefox & Linux system NSS)
verifyCommand: rpm -q nss 2>/dev/null || dpkg -l libnss3
productFamily: nss
---

## 后量子就绪度评估

:::claim{level=official source=src-nss}
Mozilla 维护的网络安全库，驱动 Firefox、Thunderbird 及部分 RHEL/Fedora 系统组件。
:::

### 能力矩阵速览

| 维度 | 支持情况 |
| --- | --- |
| 最低 PQC 支持版本 | `3.105+ (X25519MLKEM768)` |
| 默认启用版本 | `3.107+ (Firefox & Linux system NSS)` |
| TLS 1.3 ML-KEM | Default (X25519MLKEM768) |
| ML-DSA 数字签名 | 3.112+ (ML-DSA) |
| X.509 / 证书体系 | Experimental |
| Merkle Tree 证书 (MTC) | Tracking IETF |

## 关键避坑与边界说明

- **企业级 Linux 的 `crypto-policies` 覆盖**：在 RHEL、Rocky、AlmaLinux 与 Fedora 上，系统 NSS 会加载 `/etc/crypto-policies/back-ends/nss.config`；即便已升级至 NSS 3.107+，严格或旧版系统策略仍可能屏蔽混合 ML-KEM。
- **浏览器内置 NSS 与系统 NSS 分离**：Firefox 通常自带内置 `libnss3.so`，并不会直接调用 `/usr/lib64/libnss3.so`；`rpm -q nss` 仅反映宿主机系统组件版本。
- **ML-DSA 证书验证仍处演进期**：NSS 3.105+/3.107+ 已默认支持 `X25519MLKEM768` 密钥交换，但后量子 X.509 签名证书尚未进入公网浏览器根证书信任体系。

## 升级与迁移建议

1. 将系统 NSS 升级至 **3.107+**（浏览器升级至 **Firefox 132+** 或 **ESR 140+**）以获得标准 FIPS 203 `X25519MLKEM768` 协商能力。
2. 在 EL/Fedora 主机检查 `/etc/crypto-policies/back-ends/nss.config`，确认未禁用 TLS 1.3 或相关曲线。
3. 客户端浏览器可直接访问 [浏览器后量子自查页](/zh/browser/) 验证真实握手结果。

## 实测验证命令

```bash
# 查看宿主机系统 NSS 版本
rpm -q nss 2>/dev/null || dpkg -l libnss3

# 在 RHEL/Fedora/Rocky/Alma 上核对 NSS 策略后端
cat /etc/crypto-policies/back-ends/nss.config 2>/dev/null | head -n 20
```

预期结果：`nss >= 3.107`（或 `libnss3 >= 2:3.107`），且策略未禁用 TLS 1.3。

## 版本与发行版实测记录

| 目标环境 | 版本 | 状态 | 说明 |
| --- | --- | --- | --- |
| Firefox 132+ | `NSS 3.105+` | default | 默认启用 X25519MLKEM768 |
