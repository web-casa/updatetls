---
id: acme-short-lived-cert-automation
kind: guide
status: published
topic: guides
title: "100-Day & 47-Day SSL Certificate Renewal Automation Playbook"
description: "Prepare for CA/B Forum Ballot SC-081v3 (200d, 100d, 47d caps) with Certbot and acme.sh automation, DNS-01 hooks, zero-downtime reloads, and failure drills."
summary: "Operational guide for short-lived public TLS certificates under CA/Browser Forum Ballot SC-081v3: automate renewals with Certbot or acme.sh, configure systemd timers and reload hooks, monitor expiry safely, and understand what external scanners cannot verify."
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

**Direct answer:** Under CA/Browser Forum Ballot SC-081v3, maximum public TLS certificate lifetimes step down from **200 days (March 15, 2026)** to **100 days (March 15, 2027)** and **47 days (March 15, 2029)**, with Domain Control Validation (DCV) reuse shrinking to **10 days** by 2029. Manual renewals cannot scale to 47-day cycles; teams need automated ACME renewal (Certbot, `acme.sh`, or Caddy), tested zero-downtime service reload hooks, and internal timer monitoring.

:::claim{level=official source=src-cabf-sc-081v3}
SC-081v3 governs maximum certificate validity and DCV reuse periods enforced by publicly trusted CAs. Note the verification boundary: an external TLS scanner can measure your certificate's issued validity and remaining days, but it **cannot** prove that your internal cron/systemd renewal timer or reload hook is healthy.
:::

## 1. SC-081v3 Milestones & Operational Impact

| Effective Date | Max Certificate Validity | Max DCV Reuse Period | Operational Requirement |
|---|---|---|---|
| **2026-03-15** | **200 days** | 200 days | Manual annual renewals stop working; basic ACME required |
| **2027-03-15** | **100 days** | 100 days | Automated renewal + unattended `reload` hooks mandatory |
| **2029-03-15** | **47 days** | **10 days** | Full ACME automation (HTTP-01 / DNS-01) + failure alerting & ARI |

Check your domain's current SC-081v3 status on the [Certificate Lifecycle Readiness Checker](/en/certificate-readiness/).

## 2. Certbot Production Setup (systemd Timer + Deploy Hook)

Verify the timer is enabled and test renewal end-to-end without touching live certificates:

```bash
systemctl status certbot.timer
certbot renew --dry-run
```

Always pair renewal with a `--deploy-hook` so Nginx or HAProxy actually loads the new certificate without dropping connections:

```bash
cat <<'EOF' | sudo tee /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
#!/bin/sh
set -eu
nginx -t && systemctl reload nginx
EOF
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
```

**Common pitfall:** Running `certbot renew` successfully on disk while forgetting `--deploy-hook` leaves Nginx serving the expired certificate from memory until the next restart.

## 3. acme.sh Production Setup (DNS-01 for Wildcards & Internal Origins)

When port 80 is blocked, behind a firewall, or you need wildcard certificates (`*.example.com`), use DNS-01 with a least-privilege DNS API token:

```bash
# Example with scoped Cloudflare DNS-only token
export CF_Token="<least-privilege-zone-dns-edit-token>"
acme.sh --issue --dns dns_cf -d example.com -d '*.example.com' \
  --keylength ec-256

# Install to a fixed path and trigger validated reload
acme.sh --install-cert -d example.com --ecc \
  --fullchain-file /etc/nginx/ssl/example.com.fullchain.pem \
  --key-file /etc/nginx/ssl/example.com.key.pem \
  --reloadcmd "nginx -t && systemctl reload nginx"
```

## 4. Failure Drills & Alerting Checklist

Short-lived certificates reduce the grace window when a renewal breaks. Run these four checks quarterly:

1. **Dry-run in staging:** Run `certbot renew --dry-run` or `acme.sh --cron --force --staging` and verify exit code `0`.
2. **Check memory vs disk expiry:** Compare `openssl x509 -enddate -noout -in /etc/nginx/ssl/example.com.fullchain.pem` with live `openssl s_client -connect 127.0.0.1:443`.
3. **Alert at 33% remaining life (not fixed 30 days):** For 47-day certificates, a fixed 30-day alert fires too early or overlaps renewal; alert at `< 15 days` remaining (or `< 10 days` critical).
4. **Separate SC-081v3 from Chrome 2027 P-256 CA distrust:** Short-lived renewal fixes validity caps, but you should still check your CA trust chain on the [Chrome 2027 Compatibility Checker](/en/chrome-2027/).

## 5. Related Tools & Next Steps

- **Measure current certificate validity caps:** [Certificate Lifecycle Readiness](/en/certificate-readiness/)
- **Audit Nginx / server TLS configs locally:** [Offline CLI Workbench](/en/audit/)
- **Fixing Nginx PQC alongside ACME?** See [[nginx-pqc-troubleshooting]] and [[nginx]].
