# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Linux infrastructure engineers, SREs, DevOps teams, webmasters, security auditors, and technical leads who need to assess TLS / Post-Quantum Cryptography (PQC) readiness, verify Chrome 2027 CA certificate compatibility, audit older Linux hosts offline, and generate verified server upgrade configurations.

## Product Purpose

UpdateTLS is an open-source, free, zero-login cryptographic readiness and post-quantum TLS migration platform uniting five capabilities in one workflow:
1. Public multi-protocol TLS/QUIC live inspection (8 allowlisted protocols + DNS cryptography + dual-stack IPv4/IPv6 + Legacy TLS 1.0/1.1 negative probing + Chrome 2027 Root Store trust path verification);
2. Machine-readable PQC & GM/T compatibility knowledge base (64 bilingual Starlight Wiki docs + filterable matrix + `/api/v1/check-version`);
3. Declarative configuration recipe generator backed by 50 real UpdateTLS Lab container & systemd verifications (10,080 Go↔TS parity combinations across international PQC and GM/T tracks);
4. Zero-telemetry, single-binary (`CGO_ENABLED=0`) Go 1.27.5 offline host probe (`updatetls probe`) with browser-local IndexedDB audit/diff workbench and CycloneDX 1.7/1.6 CBOM interoperability;
5. Standards & Chrome 2027 / MTC / Xinchuang MiPing tracking plus MCP Server integration.

## Positioning

Unlike score-only domain scanners (A–F grades) or vendor-locked SaaS dashboards, UpdateTLS separates cryptographic capability, runtime activation, and live wire verification using one unified Go 1.27.5 engine — pairing public observation with offline origin verification and Lab-tested rollbackable recipes without ever uploading host telemetry.

## Operating Context

Used across bright-room office monitors (1440px+ desktop), laptop screens (1100–1280px), and mobile quick-check lookups (390px), in both Simplified Chinese (`zh`) and English (`en`). Documentation and offline audit workbenches are frequently opened alongside terminal sessions and CI logs.

## Capabilities and Constraints

- Zero external fonts (`@fontsource/manrope` and `@fontsource/jetbrains-mono` self-hosted only; zero Google Fonts requests).
- Zero telemetry, zero login wall, zero upload on offline workbenches (`/audit/`, `/project/`, `/fleet/`).
- Bilingual parity (`/en/` and `/zh/`) across all routes and Wiki docs, plus clean `/docs/` Starlight + Pagefind offline search + `.md` twins.
- Public scanner strictly fail-closed to 8 allowlisted TLS/QUIC protocols (`https`, `dot`, `doq`, `smtps`, `smtp-starttls`, `imaps`, `imap-starttls`, `pop3s`); SSH/DB/Redis/TLCP remain offline CLI only.
- 100% XSS-safe DOM rendering (`textContent` / `createElement` only for untrusted scan/report fields).

## Brand Commitments

- Brand name: **UpdateTLS**
- Confirmed visual DNA: preserve the light editorial ground + calibrated signal-lime precision accent + crisp obsidian ink, while eliminating visual clutter, oversaturated neon gradients, pill soup, and nested-card noise.

## Evidence on Hand

- 64 curated bilingual Wiki entries compiled from `kb/` into `data/matrix.json` & `data/version-ranges.json`.
- 50 real container & systemd verified Lab entries in `data/lab-verified.json`.
- Live embedded Chrome Root Store v45 (95 roots) and CQRP v7.0.0 cosigner list.
- 33 Playwright E2E assertions and exhaustive 10,080-case Go↔TS parity suite.

## Product Principles

1. **Verdict first, evidence beneath**: every diagnostic screen answers "what is true and what needs action" within 2 seconds before revealing wire-level detail.
2. **Honest epistemic precision**: distinguish live wire verification, static capability, and unknown/inferred states — never fabricate A+ scores or claim origin visibility behind a CDN.
3. **Calm precision across modes**: landing persuades with quiet authority; tools operate with crisp scanability; docs read like an archival engineering manual.
4. **Zero chrome noise**: remove decorative boxes, fake window frames, redundant badges, and repeated boilerplate so every pixel carries signal.
