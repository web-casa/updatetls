---
id: nginx-pqc-troubleshooting
kind: guide
status: published
topic: guides
title: "Nginx Post-Quantum TLS Troubleshooting: ML-KEM Errors & Fixes"
description: "Fix Nginx X25519MLKEM768 not negotiating, ssl_ecdh_curve unknown group errors, OpenSSL 3.5 dynamic-link mismatches, CDN edge traps, and safe rollback steps."
summary: "Symptom-driven troubleshooting playbook for Nginx post-quantum TLS 1.3: diagnose why X25519MLKEM768 falls back to X25519, fix nginx -t unknown curve errors, verify the OpenSSL library actually linked by the running worker, and safely roll back."
evidence: live_tested
aliases:
  - nginx-pqc-troubleshooting
  - nginx-x25519mlkem768-not-working
  - nginx-ssl-ecdh-curve-error
lastReviewed: 2026-12-12
translatedFrom: 2026-12-12
upstreamCheckedAt: 2026-12-12
reviewEvery: 180
relations:
  - type: prerequisite
    target: nginx
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: ubuntu-22-04
  - type: related
    target: cloudflare-edge
sources:
  - src-nginx
  - src-openssl-3-5
  - src-nginx-custom-openssl
---

**Direct answer:** When Nginx fails to negotiate hybrid `X25519MLKEM768`—or rejects `ssl_ecdh_curve` during `nginx -t`—the root cause is almost always one of five layers: (1) the running `nginx` binary is still linked to OpenSSL 3.0/3.2 rather than OpenSSL 3.5+, (2) a legacy `ssl_ecdh_curve` directive in `nginx.conf` or `conf.d/` overrides OpenSSL 3.5's default ML-KEM group list, (3) an OS-level `crypto-policies` profile (`DEFAULT` on EL9 / openSUSE) disables ML-KEM, (4) a middlebox or firewall drops oversized PQC ClientHello packets (>1,460 B), or (5) you are testing a CDN edge instead of your origin server.

:::claim{level=official source=src-nginx,src-openssl-3-5}
Nginx delegates TLS 1.3 key-exchange groups directly to the OpenSSL library linked into the `nginx` binary at runtime (`nginx -V` and `ldd`). Installing `openssl` 3.5+ in `/usr/local/bin` does not upgrade an existing distro `nginx` worker linked against `/lib/x86_64-linux-gnu/libssl.so.3`.
:::

## 1. Quick Symptom-to-Cause Matrix

| Observed Symptom | Most Likely Cause | First Command to Run |
|---|---|---|
| `nginx -t` fails: `SSL_CTX_set1_curves_list("X25519MLKEM768...") failed` | Linked OpenSSL is `< 3.5.0` (e.g., Ubuntu 22.04 OpenSSL 3.0.2 or Debian 12 OpenSSL 3.0.x) | `nginx -V 2>&1 \| grep -i openssl` |
| `nginx -t` passes, but live handshake still negotiates `X25519` | Legacy `ssl_ecdh_curve prime256v1:secp384r1;` in another vhost/include, or `TLSv1.3` disabled, or EL9 `DEFAULT` crypto-policy | `nginx -T 2>/dev/null \| grep -nE 'ssl_ecdh_curve\|ssl_protocols'` |
| `openssl version` shows `3.5.x`, yet Nginx rejects ML-KEM | PATH points to a custom `/usr/local/bin/openssl`, while `nginx` dynamically loads system OpenSSL 3.0 | `ldd $(which nginx) \| grep -E 'ssl\|crypto'` |
| Public scanner shows `X25519MLKEM768`, but origin still runs OpenSSL 3.0 | Cloudflare / Fastly / CDN terminates PQC at the edge; origin-to-edge TLS is not observed externally | Run offline host audit on the origin: [Offline CLI Workbench](/en/audit/) |
| PQC handshake times out while classical `X25519` works | Stateful firewall / DPI middlebox drops fragmented TLS 1.3 ClientHello (~1,532 B) | Compare `openssl s_client -groups X25519MLKEM768` vs `-groups X25519` |

## 2. Step-by-Step Verification (Separate Capability, Config, and Live Wire)

### Step A — Verify the Library Actually Linked by Nginx
Do not trust `openssl version` alone. Always inspect the running binary and its mapped shared library:

```bash
nginx -V 2>&1 | tr ' ' '\n' | grep -iE 'openssl|ssl'
ldd "$(command -v nginx)" | grep -E 'libssl|libcrypto'
# Check what the live worker process has mapped in memory
PID=$(pgrep -o nginx)
grep -E 'libssl|libcrypto' "/proc/${PID}/maps" | awk '{print $6}' | sort -u
```

If the linked OpenSSL is `< 3.5.0`, **do not** add `X25519MLKEM768` to `ssl_ecdh_curve`—it will break `nginx -t`. Either upgrade the host OS (e.g., Debian 13 / Ubuntu 26.04 / RHEL 10) or follow the [[legacy-os-custom-openssl]] playbook for ABI-isolated repos or static OpenSSL 3.5 / AWS-LC / BoringSSL builds.

### Step B — Audit All Effective `ssl_ecdh_curve` and `ssl_protocols` Directives
A single legacy `ssl_ecdh_curve` in an included snippet (such as an older Certbot `options-ssl-nginx.conf`) silently strips ML-KEM even on OpenSSL 3.5+:

```bash
nginx -T 2>/dev/null | grep -nE 'ssl_ecdh_curve|ssl_protocols|ssl_conf_command'
```

On OpenSSL 3.5+, either remove restrictive legacy `ssl_ecdh_curve` lines or explicitly prioritize hybrid ML-KEM with classical fallback:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
```

Need a tested drop-in config with preflight and rollback commands for your exact distro? Use the [Production PQC Config Generator](/en/generator/?service=nginx).

### Step C — Verify Live Wire Negotiation Against Loopback and Public IP
```bash
# Test against the origin directly (bypassing CDN)
openssl s_client -connect 127.0.0.1:443 -servername example.com \
  -tls1_3 -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null \
  | grep -E 'Protocol|Cipher|Server Temp Key|Peer signature'
```

Expected output when hybrid PQC is active:
`Server Temp Key: X25519MLKEM768, 1216 bits` (or `Negotiated TLS1.3 group: X25519MLKEM768`).

## 3. Safe Preflight & Instant Rollback

Always back up your TLS snippet before reloading production traffic:

```bash
cp -a /etc/nginx/conf.d/ssl.conf /etc/nginx/conf.d/ssl.conf.bak.$(date +%F)
nginx -t && systemctl reload nginx

# Instant rollback if clients report handshake errors
cp -a /etc/nginx/conf.d/ssl.conf.bak.$(date +%F) /etc/nginx/conf.d/ssl.conf
nginx -t && systemctl reload nginx
```

## 4. Next Steps in the Verification Loop

- **Audit the origin host offline (zero upload):** Run `updatetls probe` via the [Offline Audit Workbench](/en/audit/) to confirm capability, config, and loopback handshake together.
- **Check public reachability & middlebox tolerance:** Test your public domain on the [Live TLS Scanner](/en/).
- **Running Ubuntu 22.04 or EL8/EL9?** See [[ubuntu-22-04]] and [[legacy-os-custom-openssl]] for zero-OS-upgrade migration paths.
- **Want real handshake latency numbers?** See our bare-metal [Post-Quantum TLS Benchmarks](/en/benchmarks/).

## 5. Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12)

1. **Debian 12 (`nginx/1.22.1`, stock `OpenSSL 3.0.22`) — exact syntax failure when pasting `X25519MLKEM768`:**
   ```text
   [emerg] SSL_CTX_set1_curves_list("X25519MLKEM768:X25519") failed (SSL: error:0A080106:SSL routines::passed invalid argument:group 'X25519MLKEM768' cannot be set)
   nginx: configuration file /tmp/ut-repro/nginx-err.conf test failed
   ```
2. **Debian 13 (`nginx/1.26.3`, `OpenSSL 3.5.10`) — legacy override vs PQC active:**
   - With `ssl_ecdh_curve X25519:secp384r1;`, `nginx -t` succeeded yet live handshake silently dropped ML-KEM.
   - With `ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;`, `openssl s_client` negotiated `Negotiated TLS1.3 group: X25519MLKEM768` (P50 handshake latency **0.73 ms**, 1,229 handshakes/s single-worker).
