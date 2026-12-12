---
id: nss
kind: library
status: published
topic: libraries
title: Mozilla NSS
description: Mozilla’s Network Security Services library powering Firefox, Thunderbird, LibreOffice, and RHEL/Fedora system components (including curl/ipsec in some builds).
summary: Mozilla’s Network Security Services library powering Firefox, Thunderbird, LibreOffice, and RHEL/Fedora system components (including curl/ipsec in some builds).
evidence: official
aliases:
  - nss
  - mozilla-nss
  - libnss3
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations: []
sources:
  - src-nss
gotcha: On RHEL/Rocky/Fedora, system NSS obeys `/etc/crypto-policies/back-ends/nss.config`, which can restrict algorithms even on newer NSS versions.
upgradePath: Keep NSS >= 3.107 and verify active `crypto-policies` back-end configuration.
pqcStatus: default
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 3.105+ (X25519MLKEM768)
defaultEnabledVersion: 3.107+ (Firefox & Linux system NSS)
capabilities:
  mlKemTls: Default (X25519MLKEM768)
  mlDsaSig: 3.112+ (ML-DSA)
  x509MlDsa: Experimental
  mtcSupport: Tracking IETF
verifyCommand: rpm -q nss 2>/dev/null || dpkg -l libnss3
versionCommand: nss-config --version
identifiers:
  cpe: cpe:2.3:a:mozilla:network_security_services:-
  repology: nss
  packages:
    - nss
    - libnss3
distroRows:
  - target: Firefox 132+
    version: NSS 3.105+
    status: default
    note:
      en: X25519MLKEM768 enabled by default
      zh: 默认启用 X25519MLKEM768
versionRanges:
  productFamily: nss
  scheme: semver
  packages:
    - nss
    - libnss3
  aliases:
    - nss
    - mozilla-nss
  rules:
    - id: nss-3107-mlkem
      min: 3.107.0
      state: capable
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Capable (NSS 3.107+ X25519MLKEM768)
    - id: nss-below-3107
      maxExclusive: 3.107.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Upstream < 3.107 (No Standard X25519MLKEM768)
---

## PQC readiness assessment

:::claim{level=official source=src-nss}
Mozilla’s Network Security Services library powering Firefox, Thunderbird, LibreOffice, and RHEL/Fedora system components (including curl/ipsec in some builds).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `3.105+ (X25519MLKEM768)` |
| Default enabled | `3.107+ (Firefox & Linux system NSS)` |
| ML-KEM (TLS 1.3) | Default (X25519MLKEM768) |
| ML-DSA signatures | 3.112+ (ML-DSA) |
| X.509 / Certificates | Experimental |
| Merkle Tree Certs (MTC) | Tracking IETF |

## Key caveats & gotchas

- **Enterprise Linux `crypto-policies` override**: On RHEL, Rocky Linux, AlmaLinux, and Fedora, system NSS loads `/etc/crypto-policies/back-ends/nss.config`. Even with NSS 3.107+, a restrictive system policy (such as `LEGACY` or custom `FIPS` rules) can disable hybrid ML-KEM groups.
- **Bundled vs. system NSS**: Firefox on Linux often ships its own bundled `libnss3.so` inside the Firefox installation directory rather than linking `/usr/lib64/libnss3.so`. Checking `rpm -q nss` only inspects the system copy.
- **ML-DSA X.509 still evolving**: While `X25519MLKEM768` key exchange is default-enabled from NSS 3.105+/3.107+, post-quantum X.509 certificate verification remains experimental and not yet part of public browser root programs.

## Upgrade & migration path

1. Upgrade system NSS to **3.107+** (and Firefox to **132+** or **ESR 140+**) for standard FIPS 203 `X25519MLKEM768` negotiation.
2. Inspect `/etc/crypto-policies/back-ends/nss.config` on EL/Fedora hosts to verify no policy strips TLS 1.3 or ML-KEM curves.
3. For browser clients, verify live negotiation directly via the [Browser PQC Check](/en/browser/).

## Verification command

```bash
# Check installed system NSS package version
rpm -q nss 2>/dev/null || dpkg -l libnss3

# On RHEL/Fedora/Rocky/Alma, inspect active NSS crypto-policy backend
cat /etc/crypto-policies/back-ends/nss.config 2>/dev/null | head -n 20
```

Expected result: `nss >= 3.107` (or `libnss3 >= 2:3.107`) with TLS 1.3 enabled in `nss.config`.

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Firefox 132+ | `NSS 3.105+` | default | X25519MLKEM768 enabled by default |
