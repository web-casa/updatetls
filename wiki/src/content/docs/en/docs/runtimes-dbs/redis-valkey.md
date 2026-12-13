---
id: redis-valkey
kind: runtime-db
status: published
topic: runtimes-dbs
title: Redis / Valkey (TLS)
description: Both Redis and Valkey use OpenSSL for optional `tls-port` encryption; linking OpenSSL 3.5+ enables X25519MLKEM768 on TLS 1.3 connections.
summary: Both Redis and Valkey use OpenSSL for optional `tls-port` encryption; linking OpenSSL 3.5+ enables X25519MLKEM768 on TLS 1.3 connections.
evidence: live_tested
aliases:
  - redis-valkey
  - redis
  - valkey
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-redis-valkey
gotcha: Default Redis/Valkey runs plaintext on port 6379, and official Docker images based on Debian Bookworm still ship OpenSSL 3.0.
upgradePath: Enable `tls-port 6379` + `tls-protocols "TLSv1.3"`, migrate container base to Alpine 3.24 / Debian 13, and verify via `updatetls probe --target tls://127.0.0.1:6379`.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Redis 7.2+ / Valkey 8.x (linked to OpenSSL 3.5+)
defaultEnabledVersion: Opt-in (`tls-port` + OpenSSL 3.5)
capabilities:
  mlKemTls: Via OpenSSL 3.5+ (TLS 1.3)
  mlDsaSig: Via OpenSSL 3.5+
  x509MlDsa: Via OpenSSL 3.5+
  mtcSupport: N/A
verifyCommand: updatetls probe --target "tls://127.0.0.1:6379"
versionCommand: redis-server --version
identifiers:
  cpe: cpe:2.3:a:redis:redis:-
  repology: valkey
distroRows:
  - target: Valkey 8 / Redis 7.4+
    version: OpenSSL 3.5 build
    status: capable
    note:
      en: Requires tls-port & TLSv1.3 enabled
      zh: 需启用 tls-port 与 TLSv1.3
versionRanges:
  productFamily: redis-valkey
  scheme: semver
  packages:
    - redis-server
    - valkey
    - valkey-server
  aliases:
    - redis
    - valkey
    - redis-valkey
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Requires linking OpenSSL 3.5+ and TLS 1.3 enabled.
  rules:
    - id: redis-80-conditional
      min: 8.0.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires Linked OpenSSL 3.5+ & TLS 1.3)
    - id: redis-below-80
      maxExclusive: 8.0.0
      state: conditional
      evidenceState: unknown
      algorithms: []
      label: Conditional (Depends on Linked OpenSSL Version)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-redis-valkey}
Both Redis and Valkey use OpenSSL for optional `tls-port` encryption; linking OpenSSL 3.5+ enables X25519MLKEM768 on TLS 1.3 connections.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Redis 7.2+ / Valkey 8.x (linked to OpenSSL 3.5+)` |
| Default enabled | `Opt-in (`tls-port` + OpenSSL 3.5)` |
| ML-KEM (TLS 1.3) | Via OpenSSL 3.5+ (TLS 1.3) |
| ML-DSA signatures | Via OpenSSL 3.5+ |
| X.509 / Certificates | Via OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | N/A |

## Key caveats & gotchas

Default Redis/Valkey runs plaintext on port 6379, and official Docker images based on Debian Bookworm still ship OpenSSL 3.0.

## Upgrade & migration path

Enable `tls-port 6379` + `tls-protocols "TLSv1.3"`, migrate container base to Alpine 3.24 / Debian 13, and verify via `updatetls probe --target tls://127.0.0.1:6379`.

## Verification command

```bash
updatetls probe --target "tls://127.0.0.1:6379"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Valkey 8 / Redis 7.4+ | `OpenSSL 3.5 build` | capable | Requires tls-port & TLSv1.3 enabled |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12 / 2026-12-13)

- **Debian 13 (`CT 252`, `Redis server v=8.0.2` dynamically linked to `OpenSSL 3.5.10`)**: with `--tls-port` and `TLSv1.3` enabled, live handshake negotiated **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`).
- **Rocky Linux 9.9 (KVM VM, `Valkey 8.1.12` dynamically linked to `libssl.so.3.5.10`, 2026-12-13)**: two real-world caveats observed when enabling `tls-port 6380`: (1) SELinux `Enforcing` blocks `valkey-server` from binding non-default port `6380` unless labeled via `semanage port`; (2) despite mapping `OpenSSL 3.5.10`, the EL9 `DEFAULT` `crypto-policy` pins classical groups so `updatetls probe --target rediss://127.0.0.1:6380` still negotiated classical **`X25519`** (`TLS_AES_128_GCM_SHA256`).

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12)

Verified on Debian 13 (`CT 252`, `Redis server v=8.0.2` dynamically linked to `OpenSSL 3.5.10`): `--tls-port 16379 --tls-protocols "TLSv1.3"` negotiated **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`).
