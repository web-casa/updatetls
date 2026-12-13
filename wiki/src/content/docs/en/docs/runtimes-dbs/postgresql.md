---
id: postgresql
kind: runtime-db
status: published
topic: runtimes-dbs
title: PostgreSQL (TLS)
description: "PostgreSQL post-quantum TLS guide: PostgreSQL 18 adds multi-value ssl_groups for X25519MLKEM768 on OpenSSL 3.5+, while PG 17 and earlier stay classical."
summary: PostgreSQL 18 introduced multi-value `ssl_groups` enabling native X25519MLKEM768 over both SSLRequest and Direct TLS ALPN (`postgresql`) on OpenSSL 3.5+, while PostgreSQL 17 and earlier lock TLS 1.3 to classical curves via `ssl_ecdh_curve`.
evidence: live_tested
aliases:
  - postgresql
  - postgres
  - pg
  - postgresql-server
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-postgresql
gotcha: "Live-verified on OVH-PVE: (1) Debian 13 PG 17.12 rejects X25519MLKEM768 in `ssl_ecdh_curve` via `OBJ_sn2nid()` and forces P-256 even on OpenSSL 3.5.10; (2) Ubuntu 26.04 PG 18.7 still defaults `ssl_groups = X25519:prime256v1` until explicitly configured via `ALTER SYSTEM` or `postgresql.conf`."
upgradePath: Confirm server `libssl` linkage, configure `ssl_min_protocol_version = TLSv1.3` and `ssl_groups`, and audit client container images.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 18.0 (ssl_groups + OpenSSL 3.5)
defaultEnabledVersion: Not enabled by default in 18.7 (defaults to X25519:prime256v1)
capabilities:
  mlKemTls: Via OpenSSL 3.5 + ssl_groups
  mlDsaSig: Via OpenSSL 3.5
  x509MlDsa: Via OpenSSL 3.5
  mtcSupport: N/A
verifyCommand: updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct"
versionCommand: postgres --version
identifiers:
  cpe: cpe:2.3:a:postgresql:postgresql:-
  repology: postgresql
  packages:
    - postgresql
    - postgresql-server
distroRows:
  - target: Debian 13 / Ubuntu 26.04
    version: PG 17/18 + OpenSSL 3.5
    status: capable
    note:
      en: Configure ssl_groups explicitly
      zh: 需显式配置 ssl_groups 并核对客户端
  - target: postgres:17-bookworm
    version: OpenSSL 3.0
    status: unsupported
    note:
      en: Rebase to trixie image
      zh: 需迁移至 trixie 基础镜像
generatorPreset:
  os: debian-13
  service: postgresql
versionRanges:
  productFamily: postgresql
  scheme: semver
  packages:
    - postgresql
    - postgresql-server
  aliases:
    - postgresql
    - postgres
    - pg
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: PostgreSQL inherits host libcrypto/libssl; requires OpenSSL 3.5+.
  rules:
    - id: pg-18-ssl-groups
      min: 18.0.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (PG 18+ Supports Multi-Group ssl_groups; Requires OpenSSL 3.5+)
    - id: pg-17-single-curve
      min: 17.0.0
      maxExclusive: 18.0.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (PG 17 Supports Single ssl_ecdh_curve; Requires OpenSSL 3.5+)
    - id: pg-older
      maxExclusive: 17.0.0
      state: conditional
      evidenceState: unknown
      algorithms: []
      label: Conditional (PG < 17; Upgrade to PG 17/18 + OpenSSL 3.5+)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-postgresql}
PostgreSQL 18 introduced multi-value `ssl_groups` enabling native X25519MLKEM768 over both SSLRequest and Direct TLS ALPN (`postgresql`) on OpenSSL 3.5+, while PostgreSQL 17 and earlier lock TLS 1.3 to classical curves via `ssl_ecdh_curve`.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `18.0 (ssl_groups + OpenSSL 3.5)` |
| Default enabled | `Not enabled by default in 18.7 (defaults to X25519:prime256v1)` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5 + ssl_groups |
| ML-DSA signatures | Via OpenSSL 3.5 |
| X.509 / Certificates | Via OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | N/A |

## Key caveats & gotchas

Live-verified on OVH-PVE: (1) Debian 13 PG 17.12 rejects X25519MLKEM768 in `ssl_ecdh_curve` via `OBJ_sn2nid()` and forces P-256 even on OpenSSL 3.5.10; (2) Ubuntu 26.04 PG 18.7 still defaults `ssl_groups = X25519:prime256v1` until explicitly configured via `ALTER SYSTEM` or `postgresql.conf`.

## Upgrade & migration path

Confirm server `libssl` linkage, configure `ssl_min_protocol_version = TLSv1.3` and `ssl_groups`, and audit client container images.

## Verification command

```bash
updatetls probe --target "postgres://127.0.0.1:5432?mode=sslrequest" --target "postgres://127.0.0.1:5432?mode=direct"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `PG 17/18 + OpenSSL 3.5` | capable | Configure ssl_groups explicitly |
| postgres:17-bookworm | `OpenSSL 3.0` | unsupported | Rebase to trixie image |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-13)

- **Debian 13 KVM VM (`PostgreSQL 17` dynamically linked to `OpenSSL 3.5.10`)**: `updatetls probe --target "postgres://127.0.0.1:5432?mode=auto"` negotiated classical **`secp256r1 (P-256)`** (`TLS_AES_256_GCM_SHA384`, `classical_only`) over `SSLRequest`. Even on an OpenSSL 3.5.10 host, PostgreSQL 17 does not negotiate ML-KEM — upgrade to PostgreSQL 18+ with explicit `ssl_groups = 'X25519MLKEM768:X25519'` or terminate PQC TLS in front of PostgreSQL.
