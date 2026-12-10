---
id: cloudflare-edge
kind: edge-client
status: published
topic: edge-clients
title: Cloudflare Edge & Origin Pull
description: "Live-verified via UpdateTLS: Cloudflare Edge negotiates `X25519MLKEM768` by default for public browsers, hiding non-PQC origins unless audited locally. Many Universal SSL chains cu"
summary: "Live-verified via UpdateTLS: Cloudflare Edge negotiates `X25519MLKEM768` by default for public browsers, hiding non-PQC origins unless audited locally. Many Universal SSL chains currently traverse GTS WE1 (P-256 CA)."
evidence: live_tested
aliases:
  - cloudflare-edge
  - cloudflare
lastReviewed: 2026-12-09
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: boringssl
sources:
  - src-cloudflare-edge
gotcha: External online PQC scanners only measure Client → Cloudflare Edge! To verify Cloudflare → Origin, run `updatetls probe` directly on your origin server and set SSL/TLS mode to Full (Strict).
upgradePath: Enable Full (Strict) + TLS 1.3 Origin Pull, upgrade origin to OpenSSL 3.5+/Caddy, and monitor Chrome 2027 CA rotation on `/chrome-2027/`.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: Enabled globally (2024+)
defaultEnabledVersion: Default on Edge + Full (Strict) Origin Pull
capabilities:
  mlKemTls: Default Edge (X25519MLKEM768)
  mlDsaSig: Tracking MTC
  x509MlDsa: Chrome 2027 GTS WE1 watch
  mtcSupport: Active partner with Let’s Encrypt / Chrome
verifyCommand: updatetls scan --host cloudflare.com
versionCommand: updatetls scan --host cloudflare.com
identifiers:
  repology: cloudflare
distroRows:
  - target: Client → Cloudflare Edge
    version: Live Verified
    status: default
    note:
      en: X25519MLKEM768 negotiated in ~1 RTT
      zh: 实测默认协商 X25519MLKEM768
  - target: Universal SSL (GTS WE1)
    version: Chrome 2027 Watch
    status: partial
    note:
      en: Verified P-256 intermediate CA; watch auto-rotation before Mar 2027
      zh: 实测含 P-256 中间 CA，需在 2027-03 前复测自动轮换
generatorPreset:
  os: debian-13
  service: nginx
versionRanges:
  productFamily: cloudflare-edge
  scheme: numeric
  serviceManaged: true
  packages: []
  aliases:
    - cloudflare
    - cloudflare-edge
  rules:
    - id: cloudflare-edge-default
      min: "0"
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
      label: Default Enabled at Edge (Origin Link Must Be Verified Independently)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-cloudflare-edge}
Live-verified via UpdateTLS: Cloudflare Edge negotiates `X25519MLKEM768` by default for public browsers, hiding non-PQC origins unless audited locally. Many Universal SSL chains currently traverse GTS WE1 (P-256 CA).
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `Enabled globally (2024+)` |
| Default enabled | `Default on Edge + Full (Strict) Origin Pull` |
| ML-KEM (TLS 1.3) | Default Edge (X25519MLKEM768) |
| ML-DSA signatures | Tracking MTC |
| X.509 / Certificates | Chrome 2027 GTS WE1 watch |
| Merkle Tree Certs (MTC) | Active partner with Let’s Encrypt / Chrome |

## Key caveats & gotchas

External online PQC scanners only measure Client → Cloudflare Edge! To verify Cloudflare → Origin, run `updatetls probe` directly on your origin server and set SSL/TLS mode to Full (Strict).

## Upgrade & migration path

Enable Full (Strict) + TLS 1.3 Origin Pull, upgrade origin to OpenSSL 3.5+/Caddy, and monitor Chrome 2027 CA rotation on `/chrome-2027/`.

## Verification command

```bash
updatetls scan --host cloudflare.com
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| Client → Cloudflare Edge | `Live Verified` | default | X25519MLKEM768 negotiated in ~1 RTT |
| Universal SSL (GTS WE1) | `Chrome 2027 Watch` | partial | Verified P-256 intermediate CA; watch auto-rotation before Mar 2027 |

## Related entries

- [[openssl-3-5]] (related)
- [[boringssl]] (related)
