---
id: java-jdk
kind: runtime-db
status: published
topic: runtimes-dbs
title: OpenJDK / Java (JSSE)
description: "OpenJDK and Java JSSE post-quantum TLS guide: pure-Java ML-KEM/ML-DSA in JDK 24 and default SunJSSE X25519MLKEM768 in JDK 25 LTS+ independent of OpenSSL."
summary: OpenJDK 24 delivered pure-Java FIPS 203 ML-KEM (JEP 496) and FIPS 204 ML-DSA (JEP 497), and JDK 25 LTS+ enables hybrid `X25519MLKEM768` in SunJSSE TLS 1.3 independent of host OpenSSL.
evidence: live_tested
aliases:
  - java-jdk
  - java
  - jdk
  - openjdk
lastReviewed: 2026-12-12
upstreamCheckedAt: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: debian-13
sources:
  - src-java-jdk
gotcha: Applications on JDK 17 / JDK 21 LTS have zero native ML-KEM in SunJSSE unless upgraded to JDK 25 LTS or fronted by a PQC reverse proxy; custom `-Djdk.tls.namedGroups` flags can also disable ML-KEM.
upgradePath: Migrate Java services to JDK 25 LTS+, audit `-Djdk.tls.namedGroups`, or terminate PQC TLS at Nginx/Envoy/Caddy.
pqcStatus: default
verificationTier: live_tested_ovh_pve
runtimeTestRequired: true
minPqcVersion: JDK 24 (JEP 496/497 ML-KEM & ML-DSA) / JDK 25+ TLS
defaultEnabledVersion: JDK 25 LTS / 26 (X25519MLKEM768 in SunJSSE)
capabilities:
  mlKemTls: JDK 25+ SunJSSE (X25519MLKEM768)
  mlDsaSig: JEP 497 (JDK 24+)
  x509MlDsa: JDK 25+
  mtcSupport: Not yet verified
verifyCommand: java -version && updatetls probe --target "https://127.0.0.1:8443?sni=example.com"
versionCommand: java -version
identifiers:
  cpe: cpe:2.3:a:oracle:openjdk:-
  repology: openjdk
distroRows:
  - target: OpenJDK 25 LTS / 26
    version: 25+
    status: default
    note:
      en: Pure-Java ML-KEM & ML-DSA in SunJSSE
      zh: SunJSSE 纯 Java 支持 ML-KEM 与 ML-DSA
  - target: OpenJDK 17 / 21 LTS
    version: 17 / 21
    status: unsupported
    note:
      en: Requires Bouncy Castle or TLS proxy
      zh: 需升级或前置 TLS 代理
versionRanges:
  productFamily: java-jdk
  scheme: semver
  packages:
    - openjdk-24-jre-headless
    - openjdk-25-jre-headless
  aliases:
    - java
    - jdk
    - openjdk
    - java-jdk
  rules:
    - id: jdk-25-default
      min: 25.0.0
      state: default_enabled
      evidenceState: capable
      algorithms:
        - X25519MLKEM768
        - ML-KEM-768
        - ML-DSA
      label: Capable (JDK 25+ Native TLS ML-KEM & ML-DSA)
    - id: jdk-24-jca
      min: 24.0.0
      maxExclusive: 25.0.0
      state: capable
      evidenceState: capable
      algorithms:
        - ML-KEM-768
        - ML-DSA
      label: Capable (JDK 24 JEP 496/497 ML-KEM & ML-DSA Primitives)
    - id: jdk-below-24
      maxExclusive: 24.0.0
      state: unsupported
      evidenceState: unknown
      algorithms: []
      label: Classical Only (JDK < 24 Lacks Native ML-KEM)
---

## PQC readiness assessment

:::claim{level=live_tested source=src-java-jdk}
OpenJDK 24 delivered pure-Java FIPS 203 ML-KEM (JEP 496) and FIPS 204 ML-DSA (JEP 497), and JDK 25 LTS+ enables hybrid `X25519MLKEM768` in SunJSSE TLS 1.3 independent of host OpenSSL.
:::

### Capabilities snapshot

| Dimension | Support |
| --- | --- |
| Minimum PQC version | `JDK 24 (JEP 496/497 ML-KEM & ML-DSA) / JDK 25+ TLS` |
| Default enabled | `JDK 25 LTS / 26 (X25519MLKEM768 in SunJSSE)` |
| ML-KEM (TLS 1.3) | JDK 25+ SunJSSE (X25519MLKEM768) |
| ML-DSA signatures | JEP 497 (JDK 24+) |
| X.509 / Certificates | JDK 25+ |
| Merkle Tree Certs (MTC) | Not yet verified |

## Key caveats & gotchas

Applications on JDK 17 / JDK 21 LTS have zero native ML-KEM in SunJSSE unless upgraded to JDK 25 LTS or fronted by a PQC reverse proxy; custom `-Djdk.tls.namedGroups` flags can also disable ML-KEM.

## Upgrade & migration path

Migrate Java services to JDK 25 LTS+, audit `-Djdk.tls.namedGroups`, or terminate PQC TLS at Nginx/Envoy/Caddy.

## Verification command

```bash
java -version && updatetls probe --target "https://127.0.0.1:8443?sni=example.com"
```

## Observed & packaged versions

| Target | Version | Status | Notes |
| --- | --- | --- | --- |
| OpenJDK 25 LTS / 26 | `25+` | default | Pure-Java ML-KEM & ML-DSA in SunJSSE |
| OpenJDK 17 / 21 LTS | `17 / 21` | unsupported | Requires Bouncy Castle or TLS proxy |

## Related entries

- [[debian-13]] (related)

## Live-Tested Lab Evidence (`ovh-pve`, 2026-12-12)

Verified on Ubuntu 26.04 LTS (`CT 257`, `OpenJDK 25.0.5.1` pure-Java SunJSSE, independent of host OpenSSL): `SSLContext.getInstance("TLSv1.3")` negotiated **`X25519MLKEM768`** at **1.44 ms P50** (1,061 handshakes/s @ 4 workers; see [Benchmarks](/en/benchmarks/)).
