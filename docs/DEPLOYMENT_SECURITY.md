# UpdateTLS Production Deployment & Security Checklist

Before setting `ENABLE_PUBLIC_SCANNER=true` on a public-facing UpdateTLS deployment, complete every item below.

## 1. Fail-Closed Public Scanner Gate

In `NODE_ENV=production`, `POST /api/scan` is **disabled by default** (`503 Service Unavailable`) until you explicitly set:

```bash
ENABLE_PUBLIC_SCANNER=true
TURNSTILE_SITE_KEY=<your-site-key>
TURNSTILE_SECRET_KEY=<your-secret-key>
TURNSTILE_EXPECTED_HOSTNAME=updatetls.com
```

Knowledge base (`/matrix/`, `/generator/`, `/chrome-2027/leaf-vs-ca/`, `/roadmap/`, `/feeds/*`), offline workbenches (`/audit/`, `/project/`, `/fleet/`), and JSON APIs (`/api/v1/matrix`, `/api/v1/policies`) remain fully operational even when `ENABLE_PUBLIC_SCANNER=false`.

## 2. Network Egress Isolation (Defense-in-Depth Beyond Code SSRF Guards)

Although `updatetls scan` pins DNS once and blocks all RFC 6890 / private / link-local / CGNAT / metadata IPv4 & IPv6 ranges in Go:

- Run the UpdateTLS container in an isolated network namespace or dedicated egress subnet with **zero route** to internal corporate networks, Proxmox/K8s management subnets, or cloud metadata endpoints (`169.254.169.254/32`, `fd00:ec2::254/128`).
- Allow outbound egress strictly on **TCP `443, 8443, 853, 465, 587, 993, 143, 995`** (HTTPS, DoT, SMTPS, SMTP STARTTLS, IMAPS, IMAP STARTTLS, POP3S), **UDP `443, 8443, 853`** (HTTP/3 QUIC + RFC 9250 DoQ), and **UDP/TCP `53`** strictly to the configured recursive resolver (`UPDATETLS_DNS_RESOLVER` or `/etc/resolv.conf`, e.g. `1.1.1.1` / `9.9.9.9`).
- Keep **SSH (`22`), SMTP relay (`25`), PostgreSQL (`5432`), MySQL (`3306`), Redis (`6379`)** and all internal/RFC 1918/metadata destinations blocked on the public scanner worker; those protocols are audited exclusively via the offline `updatetls probe` CLI.
- Drop all other egress traffic via `nftables` / `iptables` / Kubernetes `NetworkPolicy`.

## 3. Trusted Reverse Proxy & Browser PQC Check Headers

- Keep `TRUST_CLOUDFLARE_PROXY=false` unless the origin is unreachable from the public internet (e.g., behind Cloudflare Tunnel or Authenticated Origin Pulls).
- Keep `TRUST_TLS_EDGE_HEADERS=false` unless an OpenSSL 3.5+ Nginx/Caddy/Cloudflare edge sits in front of Node (with direct public access to port `4321` blocked) and overwrites the single configured namespace (`TRUST_TLS_EDGE_SOURCE=updatetls` or `cloudflare`).
- Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` from the TLS-terminating reverse proxy.

## 4. Multi-Instance Rate Limiting

- The built-in rate limiter and 5-minute scan cache in `src/lib/scanGate.ts` live in single-process memory.
- If scaling beyond 1 replica, enforce per-IP rate limiting at the edge (Cloudflare WAF Rate Limiting Rules or Nginx `limit_req_zone`) in front of `/api/scan`.

## 5. Offline Privacy Verification

- All fonts (`Manrope`, `JetBrains Mono`) are bundled locally via `@fontsource`.
- Static offline workbenches (`/audit/`, `/project/`, `/fleet/`) issue **zero external third-party network requests** and load zero analytics scripts.
