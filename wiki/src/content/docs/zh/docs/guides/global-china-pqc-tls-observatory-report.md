---
id: global-china-pqc-tls-observatory-report
kind: guide
status: published
topic: guides
title: "2026 全球 Top 1,000 与中国精选 500 网站后量子 TLS、Chrome 2027 与国密实测报告"
description: "基于可复现 Tranco Top 1,000（北美节点）与中国精选 500 站点（杭州直连实测）的公网握手研究报告：对比混合 ML-KEM、Chrome 2027 停信风险、SC-081v3 短周期证书、HTTP/3 与 GB/T 38636 国密 TLCP 1.1。"
summary: "1,500 个公网目标实测结果：全球 Top 1,000 混合 ML-KEM 采用率达 65.1%，中国精选 500 仅 10.1%（相差 6.5 倍）；中国样本 5.5% 观测到国密 TLCP 1.1 ServerHello；2027 年 100 天证书自动化就绪度全球 44.7% vs 中国 7.5%。"
evidence: official
aliases:
  - observatory-report-2026
  - china-pqc-report-2026
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 90
relations:
  - type: related
    target: cloudflare-edge
  - type: related
    target: aws-cloudfront
  - type: related
    target: tongsuo
  - type: related
    target: openssl-3-5
sources:
  - src-cloudflare-origin-pq
  - src-aws-alb-pq
  - src-aliyun-esa-pqc
---

## 核心摘要

2026 年 12 月，UpdateTLS 使用开源统一的 Go 1.27.5 `updatetls observe` 引擎完成了两轮独立、100% 可复现的公网 TLS 实测：

1. **全球 Tranco Top 1,000（列表 `8PNVV`，`2026-12-11` 北美节点实测）**：完整评估 **716** 个可达公网 HTTPS 站点（284 个非 HTTPS 基础设施或不可达域名已从百分比分母剔除）。
2. **中国主流 500 站点精选样本（Tranco `8PNVV` 高排名 `.cn` + 8 大核心行业代表，`2026-12-13` 杭州直连、零代理实测）**：完整评估 **308** 个可达公网 HTTPS 站点（1 个触发预算截断、191 个不可达/非 HTTPS），并在同一 Pinned IP 上同步执行了纯 Go **GB/T 38636 国密 TLCP 1.1 ServerHello** 探测。

> **方法论与边界声明**：两组数据集在**样本构成**（全球流量榜 vs 中国行业精选样本）与**观测视角**（北美 vs 杭州直连）上均存在差异，对比数字反映的是样本与网络视角的综合结果，不能简化为单一地理变量。全部 1,500 条原始记录均开放 JSON/CSV 下载以供独立复算。

| 核心指标 | 全球 Top 1,000（北美节点） | 中国精选 500（杭州直连） | 关键洞察 |
| --- | ---: | ---: | --- |
| 完整评估 HTTPS 站点数 | **716 / 1,000** | **308 / 500** | 以下全部百分比的分母 |
| 混合后量子密钥交换（`X25519MLKEM768`） | **65.1%**（466/716） | **10.1%**（31/308） | 相差 **6.5 倍**，海外头部 CDN 默认开启拉动明显 |
| 仅传统密钥交换（`X25519` / `P-256`） | **34.9%**（250/716） | **89.9%**（277/308） | 国内近九成可达站点仍无抗量子密钥交换保护 |
| Chrome 2027 P-256 CA 停信风险 | **14.8%**（106/716） | **0.7%**（2/308） | 国内站点多采用未受停信影响的根证书链 |
| SC-081v3 现行周期（≤200 天） | **90.4%**（647/716） | **71.1%**（219/308） | 国内仍有 25.3% 使用 2026-03-15 前签发的 1 年期证书 |
| SC-081v3 2027 周期（≤100 天） | **44.7%**（320/716） | **7.5%**（23/308） | 国内 ACME 短周期自动化续签改造滞后显著 |
| HTTP/3（UDP QUIC）协商率 | **31.8%**（228/716） | **3.6%**（11/308） | 国内公网 443 UDP QUIC 实测协商率偏低 |
| GB/T 38636 国密 TLCP 1.1（ServerHello 观测） | 未测 | **5.5%**（17/308） | 银行金融、政务与腾讯云率先落地 TLCP 1.1 |

---

## 发现一：全球 CDN 推动 65.1% 混合 ML-KEM，国内仅 10.1%

在全球 Top 1,000 中，**Cloudflare Edge（97.7%，129/132）**、**AWS CloudFront（100%，78/78）** 与 **Fastly CDN（80.4%，41/51）** 是后量子升级的绝对主力；即便未检测到主流海外 CDN 头的站点，混合 ML-KEM 采用率也已达 **43.0%（178/414）**。

而在杭州直连实测的 **308 个中国精选站点**中：
- **68.8%（212/308）** 仍协商传统 `X25519`，**21.1%（65/308）** 协商 `secp256r1 (P-256)`，仅 **10.1%（31/308）** 协商 `X25519MLKEM768`；
- 已实测启用 `X25519MLKEM768` 的典型国内站点包括：`douban.com`、`huya.com`、`dewu.com`、`mirrors.ustc.edu.cn`、`people.com.cn`、`csdn.net`、`dji.com`、`lenovo.com.cn`、`tongsuo.net`、`smics.com`、`amazonaws.com.cn`、`azure.cn`、`apple.com.cn`、`icloud.com.cn` 等。

### 中国精选 500 样本按行业分类 ML-KEM 采用率

| 行业分类 | 完整评估数 | 已启用混合 ML-KEM | 采用率 |
| --- | ---: | ---: | ---: |
| Tranco 高排名 `.cn` 综合 | 85 | 18 | **21.2%** |
| 企业科技、车企与开源 | 35 | 6 | **17.1%** |
| 云厂商与 CDN | 27 | 2 | **7.4%** |
| 媒体与三大运营商 | 19 | 1 | **5.3%** |
| 互联网与大模型 AI | 45 | 2 | **4.4%** |
| 高校与科研镜像 | 27 | 1 | **3.7%** |
| 电商、出行与物流 | 32 | 1 | **3.1%** |
| 银行与金融支付 | 22 | 0 | **0.0%** |
| 政务与公共服务 | 16 | 0 | **0.0%** |

---

## 发现二：金融与政务 ML-KEM 为 0%，但在国密 TLCP 1.1 上率先落地（5.5%）

一个极具中国特色的技术格局分化是：**银行金融（0/22）** 与 **政务公共（0/16）** 在国际混合 ML-KEM 上均为 0%，但在 **GB/T 38636 国密 TLCP 1.1** 商用密码改造上处于领先位置。

在 308 个可达中国站点的同一 Pinned IP 443 端口上，共有 **17 个站点（5.5%）** 返回了有效的 TLCP 1.1 `ServerHello`（`ECDHE_SM4_GCM_SM3` 或 `ECC_SM4_CBC_SM3`），包括：
- **金融银行**：`ccb.com`（建设银行）、`webank.com`（微众银行）、`mybank.cn`（网商银行）、`futunn.com`（富途）
- **政务机构**：`oscca.gov.cn`（国家密码管理局）、`most.gov.cn`（科技部）、`hainan.gov.cn`
- **云厂商 / 互联网 / 高校**：`cloud.tencent.com`、`qq.com`、`xiaohongshu.com`、`yuanbao.tencent.com`、`sogou.com`、`csu.edu.cn`、`nwpu.edu.cn`、`honor.com`

> **证据边界说明**：纯 Go 探测仅验证服务端对 `0x0101` TLCP ClientHello 返回了国密套件 `ServerHello`，不包含完整的 SM2 双证书密码学验签；完整合规验签请使用 CGO 铜锁版 `updatetls-tongsuo tlcp-probe --strict`。

---

## 发现三：Chrome 2027 风险国内极低（0.7%），但 100 天证书自动化缺口巨大

- **Chrome 2027 P-256 CA 停信风险**：全球 Top 1,000 受影响比例为 **14.8%（106/716）**，中国精选 500 仅 **0.7%（2/308）**（79.2% 明确未受影响 + 12.3% 受限合规），原因是国内站点普遍使用 DigiCert/GlobalSign/GeoTrust 等未在 Chrome 2027 停信范围内的根链。
- **SC-081v3 2027 年 ≤100 天证书上限**：全球已有 **44.7%** 提前达标，中国样本仅 **7.5%（23/308）**，且仍有 **25.3%（78/308）** 在用传统 1 年期证书。对于国内运维团队，在 2027 年 3 月前落地 ACME 自动续签与 OpenSSL 3.5+ / 混合后量子网关改造同等紧迫。

---

## 开放数据集与本地复现

- **交互式观测站**：[全球与中国观测站](/zh/observatory/) · [直达中国 500 视角](/zh/observatory/?dataset=cn)
- **全球 Top 1,000 原始数据**：[JSON](/api/v1/observatory) · [CSV](/api/v1/observatory?format=csv)
- **中国精选 500 原始数据**：[JSON](/api/v1/observatory?dataset=cn) · [CSV](/api/v1/observatory?dataset=cn&format=csv)
- **本地独立复现命令**：
  ```bash
  updatetls observe \
    --input data/cn-500-sources.csv \
    --list-id 8PNVV \
    --limit 500 \
    --concurrency 16 \
    --probe-tlcp \
    --region "Your-Region" \
    --out observatory-cn.json
  ```
