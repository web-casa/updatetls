---
id: gm-tlcp-dual-cert-troubleshooting
kind: guide
status: published
topic: guides
title: "GM/T TLCP 1.1 Dual-Certificate vs. RFC 8998: Configuration & Troubleshooting"
description: "Practical engineering guide to GM/T 0024 TLCP 1.1 dual-certificate gateways, RFC 8998 TLS 1.3 SM2/SM3/SM4 differences, and Tongsuo/openHiTLS troubleshooting."
summary: "Compare GM/T 0024 TLCP 1.1 dual-certificate deployments against RFC 8998 TLS 1.3 ShangMi cipher suites, troubleshoot common Nginx-Tongsuo handshake failures, and understand objective technical evidence boundaries."
evidence: official
aliases:
  - tlcp-troubleshooting
  - gm-dual-cert
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-12
reviewEvery: 180
relations:
  - type: related
    target: tongsuo
  - type: related
    target: openhitls
  - type: related
    target: openeuler-24-03-lts
sources:
  - src-gmt-tlcp-rfc8998
  - src-tongsuo
  - src-openhitls
---

## TLCP 1.1 (Dual-Cert) vs. RFC 8998 (TLS 1.3 + SM)

:::claim{level=official source=src-gmt-tlcp-rfc8998}
GM/T 0024 TLCP 1.1 uses protocol version `0x0101` with **two distinct SM2 certificates** (one signing certificate + one encryption certificate), whereas RFC 8998 runs over standard **TLS 1.3** (`0x0304`) with ShangMi cipher suites (`TLS_SM4_GCM_SM3` / `TLS_SM4_CCM_SM3`) and a single SM2 certificate.
:::

| Dimension | TLCP 1.1 (GM/T 0024) | RFC 8998 (TLS 1.3 + SM) |
| --- | --- | --- |
| **Wire Version** | `0x0101` | TLS 1.3 (`0x0304`) |
| **Certificate Model** | Dual SM2 certs (Sign + Enc) | Single SM2 cert |
| **Standard Browser Support** | Requires GM browser (360/QAX/Tongsuo) | Requires RFC 8998-capable client |
| **Hybrid PQC Compatibility** | Separate from TLS 1.3 ML-KEM | Compatible with `curveSM2MLKEM768` in Tongsuo 8.5+ |

---

## Common Failure Modes & Fixes

### 1. Signing and Encryption Certificates Swapped
- **Symptom**: `handshake failure` or `key usage does not include digital signature / key encipherment`.
- **Root Cause**: In Nginx-Tongsuo (`enable_ntls on;`), `ssl_sign_certificate` and `ssl_enc_certificate` were reversed.
- **Check**:
  ```bash
  tongsuo x509 -in sign.crt -noout -text | grep -A2 "Key Usage"
  tongsuo x509 -in enc.crt  -noout -text | grep -A2 "Key Usage"
  ```
  `sign.crt` must carry `Digital Signature`; `enc.crt` must carry `Key Encipherment` / `Data Encipherment`.

### 2. Standard OpenSSL Linked Instead of Tongsuo
- **Symptom**: `nginx -t` fails with `unknown directive "enable_ntls"` or `unknown directive "ssl_sign_certificate"`.
- **Root Cause**: System `/usr/sbin/nginx` is linked against distro OpenSSL rather than Tongsuo (`libssl.so` built with `enable-ntls`).
- **Fix**: Verify the exact binary via `ldd $(which nginx) | grep ssl` and keep the Tongsuo-built Nginx isolated under `/opt/nginx-tongsuo` with explicit RPATH.

### 3. Standard Browsers Show TLS Error on Pure-TLCP Port
- **Symptom**: Chrome/Firefox/Safari fail to connect when a listener serves TLCP 1.1 only.
- **Fix**: Use adaptive dual-protocol listeners (Tongsuo adaptive TLS + TLCP on 443 with both RSA/ECDSA + SM2 sign/enc certs) or separate dedicated hostnames/ports for international vs. GM clients.

---

## Verification & Compliance Evidence Boundary

```bash
# 1. Verify TLCP 1.1 dual-cert handshake via Tongsuo client
tongsuo s_client -connect 127.0.0.1:443 -enable_ntls -ntls

# 2. Inventory local crypto libraries & service configs offline
updatetls probe --format json,html
```

> **Evidence Boundary**: Technical handshake and configuration outputs from `updatetls probe` or `tongsuo s_client` provide objective cryptographic verification evidence only. They do **not** constitute an official commercial cryptography compliance assessment (密评 / GM/T 0054) certificate.

- Explore GM/TLCP presets and Tongsuo dual-cert templates in the [GM/TLCP Hub](/en/gm/) and [Production Config Generator](/en/generator/?os=openeuler-2403-lts&service=nginx).
