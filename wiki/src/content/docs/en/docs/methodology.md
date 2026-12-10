---
id: methodology
kind: about
status: published
title: Evidence Model & Version-Range Methodology
description: How UpdateTLS separates capability, activation, and live verification, compiles Markdown knowledge docs into the Go probe and MCP server, and avoids false positives on distro backports.
summary: Every entry in the UpdateTLS Knowledge Base is a bilingual Markdown document with structured YAML frontmatter compiled deterministically into the JSON rules consumed by our Go probe, MCP server, REST API, and Wiki.
evidence: official
aliases:
  - methodology
  - evidence-model
  - single-source-of-truth
lastReviewed: 2026-12-10
reviewEvery: 180
relations:
  - type: related
    target: openssl-3-5
  - type: related
    target: debian-13
  - type: related
    target: openssh
sources: []
---

## Single Source of Truth Architecture

Every software entry under `wiki/src/content/docs/{en,zh}/docs/<topic>/<slug>.md` carries both human-readable engineering guidance and machine-readable `versionRanges` rules in YAML frontmatter.

At build time, `scripts/build-kb.mjs` validates all 104 bilingual documents (cross-checking WikiLinks, source citations, product-family ownership, and schema integrity) and compiles a single deterministic `data/pqc-matrix.json` artifact embedded directly into:

- **Go Offline Probe (`updatetls probe` & `updatetls check-version`)** — zero-dependency static binary evaluating installed dpkg/RPM/APK packages and container layers.
- **MCP Server (`evaluate_software_version`)** — structured PQC version verdicts for AI coding and operations agents.
- **Same-origin REST API (`/api/v1/check-version`)** — powers the interactive Version Checker embedded on knowledge-base pages.
- **Bilingual Starlight Wiki (`/[lang]/docs/`)** — full-text Pagefind search, A–Z Glossary, interactive Knowledge Graph, and plain-Markdown `.md` twins.

## Separating Capability, Activation & Live Evidence

Version-range matching **only proves inferred underlying capability** (`capabilityStatus: inferred`), never live runtime activation (`activationStatus: unknown`).

| Layer | Question Answered | How UpdateTLS Verifies It |
| --- | --- | --- |
| **Version Capability** | Does this software/library version contain FIPS 203/204 code? | Machine-readable `versionRanges` rules (`default_enabled`, `capable`, `possible_backport`, `interim`, `conditional`, `unsupported`, `unknown`) |
| **Configuration Activation** | Did the operator enable or restrict PQC groups in config? | Host probe config inspection (`nginx.conf`, `sshd_config`, `postgresql.conf`, `Caddyfile`) |
| **Live Wire Evidence** | Does the listening socket actually negotiate `X25519MLKEM768` / `MLKEM1024` / `mlkem768x25519-sha256`? | Live TLS 1.3 / QUIC / SSH / STARTTLS / Tongsuo TLCP handshakes |

## Handling Distro Epochs, Backports & Prereleases

Linux distributions routinely backport security or crypto patches into older upstream base versions (for example, RHEL 9 OpenSSL 3.0.7 / 3.2.2 or Debian security revisions).

1. **Epoch stripping & scheme awareness**: `1:9.9p1-2` (OpenSSH), `3.5.0-1deb13u1` (OpenSSL/Debian), `go1.24.0` / `go1.24rc1` (Go) each use dedicated parsers that are tested against a shared 36-case cross-language parity corpus (`tests/fixtures/version-ranges/cases.json`) in both Go and TypeScript.
2. **Prerelease vs distro revision**: `3.5.0-alpha1` or `1.24rc1` is strictly ordered *below* `3.5.0` / `1.24.0`, whereas `3.5.0-1deb13u1` or `9.9p1-2` is recognized as a distro packaging revision of the released `3.5.0` / `9.9p1` baseline.
3. **Conservative backport posture**: Enterprise distros with known downstream backport programs return `possible_backport` (`evidenceState: unknown`) rather than claiming `unsupported` or `capable` without live probe evidence.
