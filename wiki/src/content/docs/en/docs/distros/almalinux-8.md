---
id: almalinux-8
kind: distro
status: published
topic: distros
title: AlmaLinux 8 (EL8)
description: Supported Enterprise Linux 8 baseline (security support through May 2029) shipping glibc 2.28, OpenSSL 1.1.1k, and OpenSSH 8.0p1 without native NIST ML-KEM.
summary: Supported Enterprise Linux 8 baseline (security support through May 2029) shipping glibc 2.28, OpenSSL 1.1.1k, and OpenSSH 8.0p1 without native NIST ML-KEM.
evidence: official
aliases:
  - almalinux-8
  - alma-8
lastReviewed: 2026-12-10
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: openssh
  - type: related
    target: almalinux-10
  - type: related
    target: legacy-os-custom-openssl
  - type: compares-with
    target: rocky-linux-8
sources:
  - src-almalinux-8
gotcha: AlmaLinux 8 remains under security maintenance until May 2029, but its stock OpenSSL 1.1.1k and OpenSSH 8.0p1 do not implement FIPS 203 ML-KEM; glibc 2.28 also blocks dynamically linked modern scanners.
upgradePath: Migrate long-lived workloads to AlmaLinux 10 (native OpenSSL 3.5), statically compile Nginx against OpenSSL 3.5+ (--with-openssl) without touching system libssl.so.1.1, or terminate TLS via Caddy 2.10+ / OpenLiteSpeed 1.8.4+.
pqcStatus: unsupported
verificationTier: upstream_documented
runtimeTestRequired: false
minPqcVersion: N/A (OpenSSL 1.1.1k)
defaultEnabledVersion: Not supported
capabilities:
  mlKemTls: Unsupported
  mlDsaSig: Unsupported
  x509MlDsa: Unsupported
  mtcSupport: Unsupported
verifyCommand: updatetls probe --target 127.0.0.1:443 --out ./almalinux8-audit
versionCommand: cat /etc/os-release
identifiers:
  cpe: cpe:2.3:o:almalinux:almalinux:8
  repology: almalinux_8
dimensions:
  systemOpenSSL: unsupported
  openSSH: unsupported
  runtimeGoRust: capable
  webServerDefault: unsupported
  distroBackports: Security support until 2029-05; OpenSSL 1.1.1k + glibc 2.28 (static Go 1.27 binaries run cleanly)
distroRows:
  - target: OpenSSL
    version: 1.1.1k
    status: unsupported
    note:
      en: No native FIPS 203 ML-KEM or ML-DSA support
      zh: 无原生 FIPS 203 ML-KEM 或 ML-DSA 支持
  - target: OpenSSH
    version: 8.0p1
    status: unsupported
    note:
      en: Classical KEX only (no sntrup761 or mlkem768)
      zh: 仅传统密钥交换（无 sntrup761 或 mlkem768）
  - target: Go 1.27 Static CLI
    version: Independent
    status: default
    note:
      en: CGO_ENABLED=0 binary runs cleanly on glibc 2.28
      zh: CGO_ENABLED=0 静态探针可在 glibc 2.28 无依赖运行
generatorPreset:
  os: rhel-9
  service: caddy
---

## PQC readiness assessment

:::claim{level=official source=src-almalinux-8}
AlmaLinux 8 remains in security support through May 2029, but its stock OpenSSL 1.1.1k and OpenSSH 8.0p1 predated NIST FIPS 203/204 and do not provide native ML-KEM key exchange.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `N/A (OpenSSL 1.1.1k)` |
| Default enabled | `Not supported` |
| ML-KEM (TLS 1.3) | Unsupported |
| ML-DSA signatures | Unsupported |
| X.509 / Certificates | Unsupported |
| Merkle Tree Certs (MTC) | Unsupported |

## Key caveats & gotchas

AlmaLinux 8 remains under security maintenance until May 2029, so many production fleets will keep EL8 hosts running for years. However, replacing the system OpenSSL in place breaks RPM ABI compatibility; do not attempt unsupported in-place OpenSSL 3.5 overrides.

## Upgrade & migration path

Plan an in-place or side-by-side migration toward [[almalinux-10]] (native [[openssl-3-5]] + [[openssh]] 9.9+/10).

For hosts that must stay on AlmaLinux 8 without modifying `/usr/lib64/libssl.so.1.1`, use either of two safe in-place tracks (full build scripts and symbol-collision checks in [[legacy-os-custom-openssl]]):
1. **ABI-isolated custom OpenSSL 3.5+ builds:** Compile [[nginx]] statically with `--with-openssl=/usr/local/src/pqc-nginx/openssl-3.5.6` into `/opt/nginx-pqc`, or compile [[apache-httpd]] with `no-shared -fPIC` static OpenSSL + `--enable-mods-static=ssl` under `/opt/httpd-pqc` (using out-of-process `php-fpm` to avoid dual-OpenSSL segfaults);
2. **Zero-compile bundled-crypto gateways:** Offload HTTPS to [[caddy]] 2.10+, [[openlitespeed]] 1.8.4+ (bundled BoringSSL), or Debian 13 Podman/Docker containers.

## Verification command

```bash
updatetls probe --target 127.0.0.1:443 --out ./almalinux8-audit
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenSSL | `1.1.1k` | unsupported | No native FIPS 203 ML-KEM or ML-DSA support |
| OpenSSH | `8.0p1` | unsupported | Classical KEX only (no sntrup761 or mlkem768) |
| Go 1.27 Static CLI | `Independent` | default | CGO_ENABLED=0 binary runs cleanly on glibc 2.28 |

## Related entries

- [[openssl-3-5]] (related)
- [[openssh]] (related)
- [[almalinux-10]] (related)
- [[legacy-os-custom-openssl]] (related)
- [[rocky-linux-8]] (compares-with)
