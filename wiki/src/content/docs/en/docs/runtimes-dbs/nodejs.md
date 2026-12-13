---
id: nodejs
kind: runtime-db
status: published
topic: runtimes-dbs
title: Node.js (v22 / v24 / v26)
description: "Node.js v22/v24/v26 post-quantum TLS guide: Node.js 24 LTS bundles OpenSSL 3.5 for native X25519MLKEM768 in HTTPS, fetch, and TLS sockets across OSes."
summary: Node.js bundles its own OpenSSL statically unless built with `--shared-openssl`. Node.js 24 LTS upgraded to OpenSSL 3.5, bringing native X25519MLKEM768 to HTTPS/fetch/TLS sockets across all OSes.
evidence: live_tested
aliases:
  - nodejs
  - node
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-nodejs
gotcha: Node.js 20 LTS and 22 LTS bundle OpenSSL 3.0.x (no ML-KEM), even if deployed on Debian 13 or Ubuntu 26.04! Check `node -p process.versions.openssl`.
upgradePath: Upgrade runtime to Node.js 24 LTS+ and ensure `tls.DEFAULT_ECDH_CURVE` is not overridden to classical-only values.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Node.js 24+ (OpenSSL 3.5 bundled)
defaultEnabledVersion: Node.js 24 LTS / 26 (X25519MLKEM768 default)
capabilities:
  mlKemTls: Default in Node 24+ (OpenSSL 3.5)
  mlDsaSig: Node 24.7+ crypto API
  x509MlDsa: OpenSSL 3.5
  mtcSupport: Not yet verified
verifyCommand: node -p "process.versions.node + ' / OpenSSL ' + process.versions.openssl"
versionCommand: node -v
identifiers:
  cpe: cpe:2.3:a:nodejs:node.js:-
  repology: nodejs
distroRows:
  - target: Node.js 24 LTS / 26
    version: OpenSSL 3.5.x
    status: default
    note:
      en: Native X25519MLKEM768 independent of OS
      zh: 跨平台原生启用 X25519MLKEM768
  - target: Node.js 20 / 22 LTS
    version: OpenSSL 3.0.x
    status: unsupported
    note:
      en: Bundled OpenSSL 3.0 lacks ML-KEM
      zh: 内置 OpenSSL 3.0 无 ML-KEM
versionRanges:
  productFamily: nodejs
  scheme: semver
  packages:
    - nodejs
  aliases:
    - node
    - nodejs
  rules:
    - id: nodejs-24-openssl35
      min: 24.0.0
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
        - ML-DSA
      label: Capable (Node.js 24+ Bundles OpenSSL 3.5+)
    - id: nodejs-below-24
      maxExclusive: 24.0.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Legacy Node.js (< 24; Bundles OpenSSL 3.0)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-nodejs}
Node.js bundles its own OpenSSL statically unless built with `--shared-openssl`. Node.js 24 LTS upgraded to OpenSSL 3.5, bringing native X25519MLKEM768 to HTTPS/fetch/TLS sockets across all OSes.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Node.js 24+ (OpenSSL 3.5 bundled)` |
| Default enabled | `Node.js 24 LTS / 26 (X25519MLKEM768 default)` |
| ML-KEM (TLS 1.3) | Default in Node 24+ (OpenSSL 3.5) |
| ML-DSA signatures | Node 24.7+ crypto API |
| X.509 / Certificates | OpenSSL 3.5 |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Node.js 20 LTS and 22 LTS bundle OpenSSL 3.0.x (no ML-KEM), even if deployed on Debian 13 or Ubuntu 26.04! Check `node -p process.versions.openssl`.

## Upgrade & migration path

Upgrade runtime to Node.js 24 LTS+ and ensure `tls.DEFAULT_ECDH_CURVE` is not overridden to classical-only values.

## Verification command

```bash
node -p "process.versions.node + ' / OpenSSL ' + process.versions.openssl"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Node.js 24 LTS / 26 | `OpenSSL 3.5.x` | default | Native X25519MLKEM768 independent of OS |
| Node.js 20 / 22 LTS | `OpenSSL 3.0.x` | unsupported | Bundled OpenSSL 3.0 lacks ML-KEM |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12 / 2026-12-13)

- **Debian 13 KVM VM (official upstream `Node.js v24.11.1` binary, statically bundled `OpenSSL 3.5.4`, 2026-12-13)**: default `node:https` with zero custom curve config negotiated **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`) against `updatetls probe --target https://127.0.0.1:9443`.
- **Ubuntu 26.04 LTS (`CT 257`, `Node.js v22.22.1` dynamically linked with `OpenSSL 3.5.5`, 2026-12-12)**: `https.createServer` negotiated **`X25519MLKEM768`** at **0.68 ms P50** (1,789 handshakes/s @ 4 workers; see [Benchmarks](/en/benchmarks/)). Note that `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are not enabled by default.
