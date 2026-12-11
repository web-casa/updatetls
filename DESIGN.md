# UpdateTLS Design System

**World**: Axnix — Framer-grade cryptographic readiness product site & knowledge base.
**Version**: v2.17.0 (2026-12).

## Brand Identity & Architecture
- **Brand Mark (`#09 Shackle Lift`)**: `#141414` squircle (`rx=10` with `14%` subtle inner rim) pairing a white padlock body with a `#A5FD02` neon-lime upward shackle arrow (`public/favicon.svg` & `wiki/public/favicon.svg`).
- **Top Navigation (`M1` Floating Dual-Pane MegaMenu)**: Sticky 74px bar shared 1:1 across main site and `/docs/` Wiki — all 5 top-level groups (`在线检测` · `知识库` · `配置生成` · `离线审计` · `开发者`) open a centered Double-Bezel dual-pane MegaCard, paired with unified Global Search (`⌘K` / `Ctrl K`).
- **Homepage Hero (`H6` + `V3-A` Workbench)**: Vivid right lime bloom, bold headline, segmented `公网域名实时检测 | Linux 主机离线探针` switcher, Double-Bezel 8-protocol Command Deck, and live V3-A Verdict Banner + 3 Spotlight Metric Cards + 4 progressive `<details>` drawers.
- **Homepage Narrative (`B2 + B1 + B3` Synthesis)**:
  1. 4-stage closed-loop migration pipeline (`01`–`04`).
  2. Asymmetric Double-Bezel Bento grid integrating the 2024–2035 PQC transition wave chart.
  3. Sticky editorial split separating Capability, Configuration, and Live Handshake proof.
- **Footer (`F2 CTA + F3 Bento + F6 Badges`)**: Top dark `#141414` offline host probe CTA banner over a 3-card Bento grid with crisp `✓ 离线探针 0 字节外发` & `✓ 免注册免登录` badges.
- **Starlight `/docs/` Wiki**: Widened `1560px` container (`928px`–`1220px` main reading pane), `localStorage`-persisted collapsible left sidebar, and unified `github-dark-high-contrast` `#141414` dark terminal code blocks across light and dark themes.
- **Typography Guardrail**: Self-hosted Manrope (400–800) + JetBrains Mono (400–600), zero dense micro-copy (`>= 12.5px` minimum), and 100% localized Chinese UI on `/zh/`.

## Color Tokens
| Token | Value | Role |
|---|---|---|
| canvas | `#F6F6F6` | Page ground |
| card | `#FFFFFF` / `#FAFAFA` | Cards and inner panels |
| ink | `#141414` | Text, dark cards, active pills |
| muted | `#555555` / `#6E6E6E` | Secondary text |
| lime | `#3CD600` / `#A5FD02` | Primary action, bloom, dark-surface accent |
| green-deep | `#1D8C00` / wash `#EFFCEB` | Verified / pass |
| amber | `#B45309` / wash `#FFFBEB` | Partial / caution |
| red | `#C81E1E` / wash `#FEF2F2` | Affected / fail |
