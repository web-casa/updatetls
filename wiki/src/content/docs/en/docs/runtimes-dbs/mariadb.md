---
id: mariadb
kind: runtime-db
status: published
topic: runtimes-dbs
title: MariaDB 11.x
description: "MariaDB 11.x post-quantum TLS guide: inherits X25519MLKEM768 from system OpenSSL 3.5+ when TLS 1.3 and require_secure_transport are enabled."
summary: Distro-packaged MariaDB links dynamically against system OpenSSL, inheriting X25519MLKEM768 automatically on OpenSSL 3.5+ hosts when `require_secure_transport` / TLS 1.3 is enabled.
evidence: live_tested
aliases:
  - mariadb
lastReviewed: 2026-12-13
upstreamCheckedAt: 2026-12-13
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-mariadb
gotcha: Ensure `tls_version=TLSv1.2,TLSv1.3` (or `TLSv1.3`) is set and verify both server AND `libmariadb` client drivers link OpenSSL 3.5+.
upgradePath: Run on Debian 13 / Ubuntu 26.04 / RHEL 10, enable TLS 1.3, and verify live connection ciphers.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: 11.x linked to OpenSSL 3.5+
defaultEnabledVersion: Default on OpenSSL 3.5+ distros (Debian 13 / RHEL 10)
capabilities:
  mlKemTls: Via system OpenSSL 3.5+
  mlDsaSig: Via OpenSSL 3.5+
  x509MlDsa: Via OpenSSL 3.5+
  mtcSupport: N/A
verifyCommand: ldd "$(which mariadbd)" | grep -E "ssl|crypto"
versionCommand: mariadbd --version
identifiers:
  cpe: cpe:2.3:a:mariadb:mariadb:-
  repology: mariadb
distroRows:
  - target: Debian 13 / Ubuntu 26.04
    version: 11.4+ / 11.8+
    status: capable
    note:
      en: Links system OpenSSL 3.5
      zh: 链接系统 OpenSSL 3.5
versionRanges:
  productFamily: mariadb
  scheme: semver
  packages:
    - mariadb-server
  aliases:
    - mariadb
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Requires OpenSSL 3.5+ or GnuTLS 3.8.9+ linkage.
  rules:
    - id: mariadb-118-conditional
      min: 11.8.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Requires Linked OpenSSL 3.5+ / GnuTLS 3.8.9+)
    - id: mariadb-below-118
      maxExclusive: 11.8.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Older MariaDB (< 11.8)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-mariadb}
Distro-packaged MariaDB links dynamically against system OpenSSL, inheriting X25519MLKEM768 automatically on OpenSSL 3.5+ hosts when `require_secure_transport` / TLS 1.3 is enabled.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `11.x linked to OpenSSL 3.5+` |
| Default enabled | `Default on OpenSSL 3.5+ distros (Debian 13 / RHEL 10)` |
| ML-KEM (TLS 1.3) | Via system OpenSSL 3.5+ |
| ML-DSA signatures | Via OpenSSL 3.5+ |
| X.509 / Certificates | Via OpenSSL 3.5+ |
| Merkle Tree Certs (MTC) | N/A |

## Key caveats & gotchas

Ensure `tls_version=TLSv1.2,TLSv1.3` (or `TLSv1.3`) is set and verify both server AND `libmariadb` client drivers link OpenSSL 3.5+.

## Upgrade & migration path

Run on Debian 13 / Ubuntu 26.04 / RHEL 10, enable TLS 1.3, and verify live connection ciphers.

## Verification command

```bash
ldd "$(which mariadbd)" | grep -E "ssl|crypto"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 | `11.4+ / 11.8+` | capable | Links system OpenSSL 3.5 |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12 / 2026-12-13)

- **Debian 13 (`CT 252`, `mariadbd 11.8.9-MariaDB-0+deb13u1` dynamically linked to `OpenSSL 3.5.10`)**: `openssl s_client -starttls mysql -tls1_3 -groups X25519MLKEM768:X25519` negotiated **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`).
- **Rocky Linux 9.9 (KVM VM, `mariadbd 10.5.29-MariaDB` dynamically linked to `libssl.so.3.5.10`, 2026-12-13)**: even though the process maps `OpenSSL 3.5.10`, the EL9 `DEFAULT` system `crypto-policy` pins OpenSSL to classical groups — `updatetls probe --target mysql://127.0.0.1:3306` negotiated classical **`X25519`** (`TLS_AES_128_GCM_SHA256`). Linking OpenSSL 3.5 on EL9 does not guarantee MariaDB PQC without adjusting `crypto-policies` and verifying live.
- **Ubuntu 24.04 + HestiaCP (KVM VM, OpenSSL 3.0, 2026-12-13)**: `updatetls probe --target mysql://127.0.0.1:3306` negotiated classical **`X25519`**.
