---
id: strongswan
kind: ssh-proxy
status: published
topic: ssh-proxies
title: strongSwan (IPsec IKEv2)
description: Leading Linux IPsec VPN daemon supporting RFC 9370 IKEv2 multiple key exchanges with FIPS 203 ML-KEM (`ke1_mlkem768` / `ke1_mlkem1024`) starting in strongSwan 6.0.
summary: Leading Linux IPsec VPN daemon supporting RFC 9370 IKEv2 multiple key exchanges with FIPS 203 ML-KEM (`ke1_mlkem768` / `ke1_mlkem1024`) starting in strongSwan 6.0.
evidence: official
aliases:
  - strongswan
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: prerequisite
    target: openssl-3-5
sources:
  - src-strongswan
gotcha: IKEv2 ML-KEM requires BOTH peers to run strongSwan 6.0+ (or RFC 9370-capable peer) and handle fragmented UDP IKE_INTERMEDIATE packets cleanly across NAT/firewalls.
upgradePath: Upgrade site-to-site gateways to strongSwan 6.0+ with OpenSSL 3.5/ml plugin and add `ke1_mlkem768` to `swanctl.conf` proposals.
pqcStatus: capable
verificationTier: upstream_documented
runtimeTestRequired: true
minPqcVersion: 6.0.0 (RFC 9370 IKEv2 Multi-KE + ML-KEM)
defaultEnabledVersion: Opt-in `proposals` (x25519-ke1_mlkem768)
capabilities:
  mlKemTls: IKEv2 RFC 9370 (ke1_mlkem768)
  mlDsaSig: 6.0+ ML-DSA (OpenSSL 3.5 / liboqs)
  x509MlDsa: Experimental
  mtcSupport: N/A (IPsec)
verifyCommand: swanctl --version && swanctl --list-algs | grep -i mlkem
versionCommand: swanctl --version
identifiers:
  cpe: cpe:2.3:a:strongswan:strongswan:-
  repology: strongswan
distroRows:
  - target: strongSwan 6.0+
    version: 6.0.x
    status: capable
    note:
      en: RFC 9370 hybrid IKEv2 ML-KEM
      zh: 支持 RFC 9370 混合 IKEv2 ML-KEM
  - target: Debian 12 / Ubuntu 24.04
    version: 5.9.x
    status: unsupported
    note:
      en: No FIPS 203 ML-KEM plugin
      zh: 无 FIPS 203 ML-KEM 插件
versionRanges:
  productFamily: strongswan
  scheme: semver
  packages:
    - strongswan
    - strongswan-starter
  aliases:
    - strongswan
  rules:
    - id: strongswan-60-mlkem
      min: 6.0.0
      state: capable
      evidenceState: capable
      algorithms:
        - ML-KEM-768
        - ML-KEM-1024
      label: Capable (strongSwan 6.0+ RFC 9370 IKEv2 ML-KEM)
    - id: strongswan-below-60
      maxExclusive: 6.0.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Legacy strongSwan (< 6.0; No Native FIPS 203 ML-KEM)
---

## PQC readiness assessment

:::claim{level=official source=src-strongswan}
Leading Linux IPsec VPN daemon supporting RFC 9370 IKEv2 multiple key exchanges with FIPS 203 ML-KEM (`ke1_mlkem768` / `ke1_mlkem1024`) starting in strongSwan 6.0.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `6.0.0 (RFC 9370 IKEv2 Multi-KE + ML-KEM)` |
| Default enabled | `Opt-in `proposals` (x25519-ke1_mlkem768)` |
| ML-KEM (TLS 1.3) | IKEv2 RFC 9370 (ke1_mlkem768) |
| ML-DSA signatures | 6.0+ ML-DSA (OpenSSL 3.5 / liboqs) |
| X.509 / Certificates | Experimental |
| Merkle Tree Certs (MTC) | N/A (IPsec) |

## Key caveats & gotchas

IKEv2 ML-KEM requires BOTH peers to run strongSwan 6.0+ (or RFC 9370-capable peer) and handle fragmented UDP IKE_INTERMEDIATE packets cleanly across NAT/firewalls.

## Upgrade & migration path

Upgrade site-to-site gateways to strongSwan 6.0+ with OpenSSL 3.5/ml plugin and add `ke1_mlkem768` to `swanctl.conf` proposals.

## Verification command

```bash
swanctl --version && swanctl --list-algs | grep -i mlkem
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| strongSwan 6.0+ | `6.0.x` | capable | RFC 9370 hybrid IKEv2 ML-KEM |
| Debian 12 / Ubuntu 24.04 | `5.9.x` | unsupported | No FIPS 203 ML-KEM plugin |

## Related entries

- [[openssl-3-5]] (prerequisite)
