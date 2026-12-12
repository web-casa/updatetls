---
id: nginx
kind: webserver
status: published
topic: webservers
title: Nginx
description: Nginx inherits post-quantum TLS directly from its linked OpenSSL build — making `nginx -V` and `ssl_ecdh_curve` audits mandatory.
summary: Nginx inherits post-quantum TLS directly from its linked OpenSSL build — making `nginx -V` and `ssl_ecdh_curve` audits mandatory.
evidence: live_tested
aliases:
  - nginx
  - openresty
  - nginx-core
  - nginx-full
lastReviewed: 2026-12-05
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
  - type: related
    target: legacy-os-custom-openssl
  - type: related
    target: nginx-pqc-troubleshooting
sources:
  - src-nginx
gotcha: 1) Legacy `ssl_ecdh_curve X25519:secp384r1;` blocks ML-KEM even on Debian 13; 2) Pasting `X25519MLKEM768` on Ubuntu 24.04 breaks `nginx -t`. Always verify syntax before reloading.
upgradePath: Run `nginx -V` to confirm OpenSSL 3.5+, update `ssl_ecdh_curve` with classical fallback, log `$ssl_curve`, and run `nginx -t` before reloading.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Linked OpenSSL >= 3.5.0
defaultEnabledVersion: Depends on OS OpenSSL & config
capabilities:
  mlKemTls: Via OpenSSL 3.5+
  mlDsaSig: Via OpenSSL 3.5+
  x509MlDsa: Via OpenSSL 3.5+
  mtcSupport: Not yet verified
verifyCommand: nginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" && sudo nginx -t
versionCommand: nginx -V
identifiers:
  cpe: cpe:2.3:a:f5:nginx:-
  repology: nginx
  packages:
    - nginx
    - nginx-core
    - nginx-full
distroRows:
  - target: Debian 13 / Ubuntu 26.04
    version: OpenSSL 3.5
    status: default
    note:
      en: Works unless ssl_ecdh_curve overrides it
      zh: 不被旧指令覆盖时即生效
  - target: Ubuntu 24.04 / Debian 12
    version: OpenSSL 3.0
    status: unsupported
    note:
      en: Cannot negotiate ML-KEM in stock package
      zh: 仓库默认包不支持 ML-KEM
generatorPreset:
  os: debian-13
  service: nginx
versionRanges:
  productFamily: nginx
  scheme: semver
  packages:
    - nginx
    - nginx-core
    - nginx-full
    - nginx-light
  aliases:
    - nginx
    - openresty
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Requires linking OpenSSL 3.5+ (or BoringSSL/AWS-LC) and configuring ssl_ecdh_curve.
  rules:
    - id: nginx-1274-conditional
      min: 1.27.4
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires Linked OpenSSL 3.5+ & ssl_ecdh_curve Config)
    - id: nginx-older-conditional
      maxExclusive: 1.27.4
      state: conditional
      evidenceState: unknown
      algorithms: []
      label: Conditional (Depends on Linked TLS Library; Upgrade Nginx & OpenSSL to 3.5+)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-nginx}
Nginx inherits post-quantum TLS directly from its linked OpenSSL build — making `nginx -V` and `ssl_ecdh_curve` audits mandatory.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Linked OpenSSL >= 3.5.0` |
| Default enabled | `Depends on OS OpenSSL & config` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5+ |
| ML-DSA signatures | Via OpenSSL 3.5+ |
| X.509 / Certificates | Via OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

1) Legacy `ssl_ecdh_curve X25519:secp384r1;` blocks ML-KEM even on Debian 13; 2) Even `nginx.org` official mainline packages dynamically link the host OS's system `libssl` (OpenSSL 1.1.1k on EL8, 3.0.x on Ubuntu 24.04 / Debian 12), so pasting `X25519MLKEM768` breaks `nginx -t`. Always verify syntax before reloading.

## Upgrade & migration path

Run `nginx -V` to confirm OpenSSL 3.5+, update `ssl_ecdh_curve` with classical fallback, log `$ssl_curve`, and run `nginx -t` before reloading.

On legacy LTS hosts (AlmaLinux 8 / Rocky 8 / Debian 11–12 / Ubuntu 20.04–24.04) that cannot upgrade the OS yet, compile Nginx under `/opt/nginx-pqc` with `--with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.6` to **statically embed OpenSSL 3.5+** with zero system `libssl.so` conflict or package-manager rollback (see [[legacy-os-custom-openssl]]).

**Actionable next steps:**
- Generate a tested Nginx PQC config with preflight & rollback commands: [Production Config Generator](/en/generator/?service=nginx)
- Hitting `X25519MLKEM768` fallback or `nginx -t` curve errors? Read [[nginx-pqc-troubleshooting]]
- Automating 100-day / 47-day certificates with safe `nginx -t && systemctl reload nginx` hooks? See [[acme-short-lived-cert-automation]]
- Verify capability, config, and loopback handshake locally with zero upload: [Offline CLI Workbench](/en/audit/)

## Verification command

```bash
nginx -V 2>&1 | grep -oE "OpenSSL [0-9.a-z-]+" && sudo nginx -t
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `OpenSSL 3.5` | default | Works unless ssl_ecdh_curve overrides it |
| Ubuntu 24.04 / Debian 12 | `OpenSSL 3.0` | unsupported | Cannot negotiate ML-KEM in stock package |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)
- [[legacy-os-custom-openssl]] (related)
