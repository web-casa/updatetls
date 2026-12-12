---
id: acme-short-lived-cert-automation
kind: guide
status: published
topic: guides
title: "100 天与 47 天 SSL 证书自动续签实战指南（Certbot / acme.sh）"
description: "面向 CA/B Forum SC-081v3 证书周期缩减（200天/100天/47天），提供 Certbot 与 acme.sh 自动续签、DNS-01、平滑 reload、告警阈值与故障演练清单。"
summary: "面向运维团队的短周期证书自动化实战手册：对照 SC-081v3 时间表，落地 Certbot 与 acme.sh 的无人值守续签、验证 reload 钩子、排查磁盘已更新但内存未重载等隐患。"
evidence: official
aliases:
  - acme-short-lived-cert-automation
  - 100-day-ssl-certificate-automation
  - 47-day-certificate-renewal
  - sc-081v3-acme-playbook
lastReviewed: 2026-12-12
translatedFrom: 2026-12-12
upstreamCheckedAt: 2026-12-12
reviewEvery: 180
relations:
  - type: related
    target: nginx
  - type: related
    target: caddy
  - type: related
    target: apache-httpd
  - type: related
    target: chrome-chromium
sources:
  - src-cabf-sc-081v3
  - src-certbot-docs
  - src-acme-sh
---

**直接结论：** 根据 CA/Browser Forum Ballot SC-081v3，公网信任 SSL/TLS 证书最长有效期正分阶段缩减：**2026-03-15 起 ≤ 200 天**、**2027-03-15 起 ≤ 100 天**、**2029-03-15 起 ≤ 47 天**（同时域名控制权验证 DCV 复用期缩至 **10 天**）。靠人工手动替换证书已无法适应 100 天与 47 天周期，必须落地 ACME 全自动续签（Certbot / `acme.sh` / Caddy）、经过校验的平滑 `reload` 钩子与续签失败告警。

:::claim{level=official source=src-cabf-sc-081v3}
SC-081v3 约束的是公网 CA 签发证书的最长有效期与 DCV 复用周期。请务必注意检测边界：公网在线检测只能读取当前证书的签发天数与剩余天数，**无法证明**你服务器内部的 cron / systemd 续签定时器或 reload 钩子是否健康。
:::

## 1. SC-081v3 关键节点与运维影响

| 生效日期 | 证书最长有效期 | DCV 复用期上限 | 对运维的实际要求 |
|---|---|---|---|
| **2026-03-15** | **200 天** | 200 天 | 传统一年一换已失效，需上线基础 ACME 自动化 |
| **2027-03-15** | **100 天** | 100 天 | 必须具备无人值守自动续签与无损 `reload` 钩子 |
| **2029-03-15** | **47 天** | **10 天** | 全链路自动化（HTTP-01 / DNS-01）+ 失败告警与 ARI 支持 |

可先前往 [证书生命周期就绪度专题](/zh/certificate-readiness/) 核验域名当前证书的 SC-081v3 合规档位。

## 2. Certbot 生产级配置（systemd 定时器 + Deploy Hook）

先确认定时器处于活跃状态，并执行不改动生产证书的全流程演练：

```bash
systemctl status certbot.timer
certbot renew --dry-run
```

务必配置 `--deploy-hook`（或放入 `/etc/letsencrypt/renewal-hooks/deploy/`），确保续签后 Nginx / HAProxy 真正完成配置语法预检与平滑重载：

```bash
cat <<'EOF' | sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
#!/bin/sh
set -eu
nginx -t && systemctl reload nginx
EOF
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

**高频踩坑点**：磁盘上证书已经续签成功，但未配置 `reload` 钩子，导致 Nginx 进程内存中一直挂着即将过期的旧证书，直到网站突然报错。

## 3. acme.sh 生产级配置（DNS-01 泛域名与无 80 端口场景）

如果源站未开放 80 端口、位于内网/CDN 后方，或需要签发泛域名证书（`*.example.com`），推荐使用最小权限 DNS API Token 走 DNS-01：

```bash
# 示例：仅授予目标域名 DNS Edit 权限的 API Token
export CF_Token="<最小权限-DNS-API-Token>"
acme.sh --issue --dns dns_cf -d example.com -d '*.example.com' \
  --keylength ec-256

# 安装到固定路径并绑定预检 + 平滑 reload
acme.sh --install-cert -d example.com --ecc \
  --fullchain-file /etc/nginx/ssl/example.com.fullchain.pem \
  --key-file /etc/nginx/ssl/example.com.key.pem \
  --reloadcmd "nginx -t && systemctl reload nginx"
```

## 4. 季度故障演练与告警阈值清单

证书周期缩短后，一旦续签任务静默失败，留给人工介入的缓冲期会大幅压缩，建议按季度检查 4 项：

1. **模拟续签演练**：执行 `certbot renew --dry-run` 或 `acme.sh --cron --force --staging`，确认返回码为 `0`。
2. **核对磁盘与内存一致性**：对比 `openssl x509 -enddate -noout -in /etc/nginx/ssl/example.com.fullchain.pem` 与直连 `openssl s_client -connect 127.0.0.1:443` 返回的到期日是否完全一致。
3. **按比例设置告警阈值（不要写死 30 天）**：对于 47 天短周期证书，固定 30 天告警会频繁误报；建议按剩余有效期 `< 15 天` 预警、`< 10 天` 紧急告警。
4. **区分 SC-081v3 与 Chrome 2027 P-256 CA 停信**：自动续签解决的是有效期问题，仍建议同步到 [Chrome 2027 证书链检测](/zh/chrome-2027/) 确认中间 CA 是否受 2027-03-15 停信影响。

## 5. 下一步验证闭环

- **在线核查当前证书周期**：[证书生命周期就绪度专题](/zh/certificate-readiness/)
- **离线主机全面体检**：[离线审计工作台](/zh/audit/)
- **同时在排查 Nginx 后量子配置？** 请查阅 [[nginx-pqc-troubleshooting]] 与 [[nginx]]。
