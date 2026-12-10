# UpdateTLS Design System

**World**: Lab Test Report — an accredited test report lying on a desk.
**Version**: v2.15.0 (2026-12). Replaces the v2.14 "Swiss Precision Paper + Signal Lime" world.
**Applies to**: Astro main site (`src/`) and the Starlight bilingual knowledge base (`wiki/`).

---

## 1. Thesis

UpdateTLS issues evidence, not scores. So every surface is set as a page of a test report
(ISO/IEC 17025 style): a desk ground, white report sheets, a header block with report number and
basis, numbered chapters and clauses, clause tables with a verdict column, and rubber stamps that are
reserved for results actually observed in a live handshake.

Mode discipline:

- **Persuade** (`/[lang]/`): the homepage *is* page 1 of a report. The working scan form lives in clause
  1.1 (委托对象 / Target). Findings render as chapter 2 (clauses 2.1–2.7), supplementary probes as
  chapter 3, scope and limitations as chapter 4. Appendices A–D sit on the desk below.
- **Operate** (generator, audit, chrome-2027, gm, matrix …): same palette and grammar, controls are
  square, labels are steel sans (never mono uppercase eyebrows).
- **Read** (`/[lang]/docs/`): each entry is one report sheet — header block (topic, evidence grade,
  PQC status, review date, `.md` twin), conclusion between two rules, CSS-counter-numbered chapters
  (`1`, `1.1`), clause-style tables, claims as statement + evidence line (no coloured side stripes).
  The portal is a numbered table of contents.

## 2. Color

| Token | Value | Role |
|---|---|---|
| desk | `#E9EBEE` | Page ground (the desk) |
| sheet | `#FFFFFF` | Report sheet; elevation = `--sheet-shadow` only |
| sheet-alt | `#F4F5F7` | Quiet band inside a sheet |
| ink | `#111418` | Body and headings |
| ink-muted | `#3D4550` | Secondary text |
| ink-subtle | `#5F6873` | Captions, metadata |
| rule | `#D5DAE1` / `#E6E9EE` | Hairlines |
| steel | `#2F4A6D` | Clause numbers, header labels, chapter rules (2px), focus ring, notice band |
| steel-wash | `#EAF0F7` | Active menu item, selection tint `#CFE0F2` |
| pass | `#1F7A3A` / wash `#E8F3EC` | 合格 / 已验证 |
| caution | `#8A5A00` / wash `#FBF3E2` | 待核实 / partial |
| fail | `#C8102E` / wash `#FCEBEE` | 不合格 / 受影响 |

Verdict colour appears in verdict words, boxed tags (`.rpt-tag`, 1px currentColor border) and stamps —
never as tinted card backgrounds or side stripes.

## 3. Typography

Self-hosted via `@fontsource` (zero external requests):

- **IBM Plex Sans** + **Noto Sans SC** (unicode-range sliced) — UI, headings (Chinese display at 900).
- **IBM Plex Mono** — only for data: domains, algorithm names, ports, serials, clause numbers, byte counts.
- Headings `letter-spacing: -0.02em … -0.03em`, `text-wrap: balance`; body `text-wrap: pretty`,
  docs body 1rem / 1.85; tabular numerals everywhere data is aligned.

## 4. Components (`src/styles/global.css`, `@layer components`)

- `.rpt-sheet` — white sheet with `--sheet-shadow`.
- `.rpt-chapter` (+ `__no`, `__title`) — chapter heading over a 2px steel rule.
- `.rpt-meta` — header definition list (报告编号 / 检测依据 / 检测设备 / 签发时间 / 报告状态).
- `.rpt-table` (+ `--stack` for phones) — clause table: steel header rule, hairline rows.
- `.rpt-no`, `.rpt-v--pass|caution|fail|na`, `.rpt-tag`, `.rpt-folio`.
- `.rpt-stamp--pass|fail` — circular SVG stamps overlapping the clause table; animate once
  (`rpt-stamp-in`, 420ms expo) when a live result lands; hidden on phones.
- Letterhead: 36px steel notice band, 68px desk header with square check mark logo, text nav with
  2px steel underline for the active group, outlined "离线探针" CTA. Mirrored 1:1 in
  `wiki/src/theme/overrides/Header.astro` and `wiki/src/components/SiteFooter.astro`.

Radii: 0–4px. Pills are retired; tags are boxed rectangles.

## 5. Motion

`--ease-expo: cubic-bezier(0.16, 1, 0.3, 1)`. One authored moment: the stamp press on a live result,
plus a 2px steel scanning rule while probing and a 280ms reveal of the findings. All disabled under
`prefers-reduced-motion`.

## 6. Verification

- `impeccable detect --json --changed`, `pnpm check` (0/0/0), 33 Playwright E2E.
- Real-browser screenshots at 1440×900 and 390×844: homepage sample + live scan, docs portal, entry
  page, generator / audit / chrome-2027 / matrix / gm / roadmap.
