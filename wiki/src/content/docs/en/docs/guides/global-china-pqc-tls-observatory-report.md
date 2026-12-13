---
id: global-china-pqc-tls-observatory-report
kind: guide
status: published
topic: guides
title: "2026 Global Top 1,000 & China Curated 500 Post-Quantum TLS, Chrome 2027 & TLCP Empirical Report"
description: "Reproducible live handshake study comparing Global Tranco Top 1,000 (US-East) and a China Curated 500 sample (China Mainland direct) across hybrid ML-KEM, Chrome 2027 P-256 CA risk, SC-081v3 short-lived certificates, HTTP/3, and GB/T 38636 TLCP 1.1."
summary: "Empirical TLS 1.3 & TLCP 1.1 findings from 1,500 public targets: 65.1% hybrid ML-KEM in Global Tranco Top 1,000 vs. 10.1% in China Curated 500, 5.5% TLCP 1.1 ServerHello observed in China, and a sharp 44.7% vs. 7.5% gap in 2027 <=100-day certificate automation readiness."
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

## Executive Summary

In December 2026, UpdateTLS conducted two independent, reproducible public TLS observation campaigns using the open-source Go 1.27.5 `updatetls observe` engine:

1. **Global Tranco Top 1,000 (`list 8PNVV`, scanned `2026-12-11` from US-East)**: 716 reachable HTTPS endpoints evaluated (284 non-HTTPS infrastructure or unreachable domains excluded from percentages).
2. **China Curated 500 (`Tranco 8PNVV` high-rank `.cn` + 8 core domestic industries, scanned `2026-12-13` via China Mainland direct network with zero proxy)**: 308 fully evaluated HTTPS endpoints (1 budget-exhausted, 191 non-HTTPS/unreachable), with an additional bounded pure-Go **GB/T 38636 TLCP 1.1 ServerHello** probe on the exact same pinned IP.

> **Methodology Caveat**: The two datasets differ in both sample construction (global traffic ranking vs. curated China industry sample) and network vantage point (US-East vs. China Mainland direct). Differences reflect **combined sample and vantage-point effects**, not a controlled geographic A/B test of identical domains. All raw records are published for independent verification.

| Metric | Global Tranco Top 1,000 (US-East) | China Curated 500 (China Mainland Direct) | Key Observation |
| --- | ---: | ---: | --- |
| Evaluated HTTPS Endpoints | **716 / 1,000** | **308 / 500** | Denominator for all percentages below |
| Hybrid ML-KEM Key Exchange (`X25519MLKEM768`) | **65.1%** (466/716) | **10.1%** (31/308) | 6.5× gap driven by global CDN defaults |
| Classical-Only Key Exchange (`X25519` / `P-256`) | **34.9%** (250/716) | **89.9%** (277/308) | Nearly 9 in 10 evaluated CN sites remain classical |
| Chrome 2027 P-256 CA Risk | **14.8%** (106/716) | **0.7%** (2/308) | CN sites predominantly use unaffected roots |
| SC-081v3 ≤200d (Current) | **90.4%** (647/716) | **71.1%** (219/308) | 25.3% of CN sites still carry pre-2026 1-year certs |
| SC-081v3 ≤100d (March 2027 Ready) | **44.7%** (320/716) | **7.5%** (23/308) | Major ACME automation backlog in China |
| HTTP/3 (UDP QUIC) Negotiated | **31.8%** (228/716) | **3.6%** (11/308) | Low public UDP/443 QUIC negotiation in CN |
| GB/T 38636 TLCP 1.1 (`ServerHello` Observed) | Not probed | **5.5%** (17/308) | Finance, gov, and Tencent Cloud lead TLCP adoption |

---

## Key Finding 1: Global CDN Defaults Drive 65.1% Hybrid ML-KEM, While China Trails at 10.1%

In the Global Tranco Top 1,000 snapshot, **Cloudflare Edge (97.7%, 129/132)**, **AWS CloudFront (100%, 78/78)**, and **Fastly CDN (80.4%, 41/51)** account for the majority of `X25519MLKEM768` adoption. Sites without detected major global CDN headers still reach **43.0% (178/414)** hybrid ML-KEM adoption.

In contrast, across the **308 evaluated China Curated 500 endpoints** probed directly from China Mainland:
- **68.8% (212/308)** negotiated classical `X25519`, **21.1% (65/308)** negotiated `secp256r1 (P-256)`, and only **10.1% (31/308)** negotiated `X25519MLKEM768`.
- Notable China endpoints negotiating `X25519MLKEM768` live include `douban.com`, `huya.com`, `dewu.com`, `mirrors.ustc.edu.cn`, `people.com.cn`, `csdn.net`, `dji.com`, `lenovo.com.cn`, `tongsuo.net`, `smics.com`, `amazonaws.com.cn`, `azure.cn`, `apple.com.cn`, and `icloud.com.cn`.

### China Curated 500 Hybrid ML-KEM Breakdown by Industry

| Industry Category | Evaluated | Hybrid ML-KEM | ML-KEM Rate |
| --- | ---: | ---: | ---: |
| Tranco High-Rank `.cn` General | 85 | 18 | **21.2%** |
| Enterprise, Auto & Open Source | 35 | 6 | **17.1%** |
| Cloud & CDN | 27 | 2 | **7.4%** |
| Media & Telecom | 19 | 1 | **5.3%** |
| Internet & AI | 45 | 2 | **4.4%** |
| Education & Research | 27 | 1 | **3.7%** |
| E-Commerce, Travel & Logistics | 32 | 1 | **3.1%** |
| Finance & Banking | 22 | 0 | **0.0%** |
| Government & Public | 16 | 0 | **0.0%** |

---

## Key Finding 2: GB/T 38636 TLCP 1.1 Is Active in Chinese Finance & Government (5.5% ServerHello Observed)

While Finance & Banking (0/22) and Government (0/16) showed **0% international ML-KEM**, they lead **GB/T 38636 TLCP 1.1** commercial cryptography deployment.

Using UpdateTLS's bounded pure-Go `ProbeTLCPWireWithOptions` on the exact same pinned IP (`port 443`), **17 of 308 evaluated endpoints (5.5%)** returned a valid TLCP 1.1 `ServerHello` (`ECDHE_SM4_GCM_SM3` or `ECC_SM4_CBC_SM3`), including:
- **Finance**: `ccb.com`, `webank.com`, `mybank.cn`, `futunn.com`
- **Government**: `oscca.gov.cn` (State Cryptography Administration), `most.gov.cn`, `hainan.gov.cn`
- **Cloud / Internet / Education**: `cloud.tencent.com`, `qq.com`, `xiaohongshu.com`, `yuanbao.tencent.com`, `sogou.com`, `csu.edu.cn`, `nwpu.edu.cn`, `honor.com`

> **Evidence Boundary**: A pure-Go TLCP `ServerHello` observation confirms the server actively responds to a `0x0101` TLCP ClientHello with a ShangMi cipher suite; it does **not** perform full SM2 dual-certificate cryptographic signature verification (which requires the CGO Tongsuo adapter `updatetls-tongsuo tlcp-probe --strict`).

---

## Key Finding 3: Chrome 2027 P-256 Risk vs. SC-081v3 Short-Lived Certificate Readiness

- **Chrome 2027 P-256 CA Distrust**: Affects **14.8% (106/716)** of evaluated Global Top 1,000 sites, compared to only **0.7% (2/308)** in the China Curated 500 sample (79.2% verified clear + 12.3% constrained clear).
- **SC-081v3 Certificate Validity Cap (≤100d in March 2027)**: **44.7% (320/716)** of Global sites already issue ≤100-day certificates, whereas only **7.5% (23/308)** of evaluated China sites do—and **25.3% (78/308)** still serve pre-March-2026 legacy 1-year certificates. Automated ACME renewal will be the single largest operational hurdle for Chinese infrastructure ahead of 2027.

---

## Open Datasets & Reproducibility

- **Interactive Observatory**: [Global & China Observatory](/en/observatory/) · [China 500 View](/en/observatory/?dataset=cn)
- **Global Top 1,000 Raw Data**: [JSON](/api/v1/observatory) · [CSV](/api/v1/observatory?format=csv)
- **China Curated 500 Raw Data**: [JSON](/api/v1/observatory?dataset=cn) · [CSV](/api/v1/observatory?dataset=cn&format=csv)
- **Reproduce locally**:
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
