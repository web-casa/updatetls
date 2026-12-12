---
id: python
kind: runtime-db
status: published
topic: runtimes-dbs
title: Python (ssl / cryptography)
description: Python’s `ssl` module dynamically links the host/pyenv OpenSSL library, while `pyca/cryptography` wheels bundle their own OpenSSL/Rust crypto build.
summary: Python’s `ssl` module dynamically links the host/pyenv OpenSSL library, while `pyca/cryptography` wheels bundle their own OpenSSL/Rust crypto build.
evidence: live_tested
aliases:
  - python
  - python3
  - cpython
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
  - type: related
    target: debian-13
sources:
  - src-python
gotcha: Official python.org macOS/Windows installers and manylinux containers may bundle OpenSSL 3.0 even on newer hosts. Always check `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`.
upgradePath: Run Python on Debian 13 / Ubuntu 26.04 / Fedora 44 / Arch (OpenSSL 3.5+/4.1) and avoid `ctx.set_ecdh_curve("prime256v1")`.
pqcStatus: capable
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Python linked to OpenSSL 3.5+ (or cryptography 45+)
defaultEnabledVersion: Inherits linked OpenSSL 3.5+
capabilities:
  mlKemTls: Via linked OpenSSL 3.5+
  mlDsaSig: cryptography / OpenSSL 3.5+
  x509MlDsa: Tracking upstream
  mtcSupport: Not yet verified
verifyCommand: python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
versionCommand: python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
identifiers:
  cpe: cpe:2.3:a:python:python:-
  repology: python
distroRows:
  - target: Debian 13 / Ubuntu 26.04 / Fedora 44
    version: Python 3.13/3.14 + OpenSSL 3.5
    status: default
    note:
      en: ssl module inherits OpenSSL 3.5 ML-KEM
      zh: ssl 模块自动继承 OpenSSL 3.5 ML-KEM
  - target: Debian 12 / Ubuntu 24.04
    version: Python 3.11/3.12 + OpenSSL 3.0
    status: unsupported
    note:
      en: Classical TLS only
      zh: 仅经典 TLS
versionRanges:
  productFamily: python
  scheme: semver
  packages:
    - python3
  aliases:
    - python
    - python3
    - cpython
  requires:
    - product: openssl
      minVersion: 3.5.0
      note: Python ssl module delegates directly to linked OpenSSL.
  rules:
    - id: python-313-conditional
      min: 3.13.0
      state: conditional
      evidenceState: unknown
      algorithms:
        - X25519MLKEM768
      label: Conditional (Inherits Linked OpenSSL 3.5+)
    - id: python-older-conditional
      maxExclusive: 3.13.0
      state: conditional
      evidenceState: unknown
      algorithms: []
      label: Conditional (Inherits Linked OpenSSL Version)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-python}
Python’s `ssl` module dynamically links the host/pyenv OpenSSL library, while `pyca/cryptography` wheels bundle their own OpenSSL/Rust crypto build.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Python linked to OpenSSL 3.5+ (or cryptography 45+)` |
| Default enabled | `Inherits linked OpenSSL 3.5+` |
| ML-KEM (TLS 1.3) | Via linked OpenSSL 3.5+ |
| ML-DSA signatures | cryptography / OpenSSL 3.5+ |
| X.509 / Certificates | Tracking upstream |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Official python.org macOS/Windows installers and manylinux containers may bundle OpenSSL 3.0 even on newer hosts. Always check `python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"`.

## Upgrade & migration path

Run Python on Debian 13 / Ubuntu 26.04 / Fedora 44 / Arch (OpenSSL 3.5+/4.1) and avoid `ctx.set_ecdh_curve("prime256v1")`.

## Verification command

```bash
python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Debian 13 / Ubuntu 26.04 / Fedora 44 | `Python 3.13/3.14 + OpenSSL 3.5` | default | ssl module inherits OpenSSL 3.5 ML-KEM |
| Debian 12 / Ubuntu 24.04 | `Python 3.11/3.12 + OpenSSL 3.0` | unsupported | Classical TLS only |

## Related entries

- [[openssl-3-5]] (prerequisite)
- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12)

Verified on Debian 13 (`CT 252`, `Python 3.13.5 | OpenSSL 3.5.10`): `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` with `TLSv1.3` negotiated **`X25519MLKEM768`** (`TLS_AES_256_GCM_SHA384`) out of the box with zero extra configuration.
