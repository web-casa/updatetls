# UpdateTLS Design System

**Aesthetic Direction**: Swiss Precision Paper + Obsidian Terminal + Calibrated Signal Lime
**Version**: v2.14.0 (2026-12)
**Applies to**: Astro Main Site (`src/`) and Starlight Bilingual Knowledge Base (`wiki/`)

---

## 1. Visual Philosophy & Mode Discipline

UpdateTLS is a **cryptographic precision instrument**, not a marketing template. Every visual decision obeys three rules:

1. **No Nested Cards**: A container uses hairline dividers (`1px solid rgba(16, 18, 16, 0.085)`) and whitespace instead of boxes-inside-boxes.
2. **Epistemic Clarity First**: Scan results follow a strict 3-layer pyramid:
   - **Layer 1 (2-Second Verdict)**: Single-line protocol status + primary negotiated algorithm + contextual next-action CTA + 5-column hairline telemetry strip.
   - **Layer 2 (Structured Inspection Ledger)**: Two-column wire/certificate inspection ledger with proportional ClientHello MTU bar (1,460 B TCP MSS reference) and vertical Chrome 2027 trust chain, followed by the 4-panel advanced protocol ledger.
   - **Layer 3 (Epistemic Scope)**: Quiet factual boundary note separating live observations from origin/CDN unknowns.
3. **Mode-Specific Density**:
   - **Operate** (`/`, `/generator/`, `/audit/`, `/chrome-2027/`, `/gm/`): Precision instrument sheets, monospace `tabular-nums`, keyboard-first inputs, hairline data tables.
   - **Read** (`/docs/`): Book-grade Starlight typography, generous line-height (`1.72`), crisp H2 hairline separators, inline compact VersionChecker bar, zero eyebrow clutter.

---

## 2. Color Tokens

### Light Paper Ground (Primary Surface System)
| Token | Value | Role |
|---|---|---|
| `--color-canvas` | `#F8F9F7` | Warm architectural paper canvas |
| `--color-surface` | `#FFFFFF` | Single-elevation instrument sheet |
| `--color-surface-alt` | `#F1F3EE` | Recessed protocol rail / quiet footer band |
| `--color-ink` | `#101210` | Primary obsidian ink (body & headings) |
| `--color-ink-muted` | `#4A4F4A` | Secondary descriptions & labels |
| `--color-ink-subtle` | `#707670` | Telemetry captions & metadata |
| `--color-border` | `rgba(16, 18, 16, 0.085)` | Primary hairline divider |
| `--color-border-strong` | `rgba(16, 18, 16, 0.16)` | Interactive hover / structural boundary |

### Calibrated Signal Lime & Semantic States
| Token | Value | Role |
|---|---|---|
| `--color-lime-deep` | `#167800` | WCAG AA+ signal lime ink on white/paper |
| `--color-lime` | `#2BC400` | Signal dot & focus ring (`2px solid`) |
| `--color-lime-bright` | `#98F514` | Accent text/caret on `#101210` obsidian terminal surfaces ONLY |
| `--color-verified-bg` | `#ECF8E5` | Verified / Observed Live subtle wash |
| `--color-amber` / `--color-amber-bg` | `#9A5708` / `#FDF6EA` | Partial / Warning / Classic-only notice |
| `--color-danger` / `--color-danger-bg` | `#B91C1C` / `#FEF2F2` | Failure / Legacy TLS 1.0–1.1 / Affected CA |

---

## 3. Typography

Zero external font CDN requests; all typefaces are bundled locally via `@fontsource`.

- **Display & UI Sans**: `"Manrope", "PingFang SC", "Hiragino Sans GB", "Noto Sans SC", ui-sans-serif, system-ui, sans-serif`
  - Headings: `letter-spacing: -0.028em; text-wrap: balance;`
  - Paragraphs: `text-wrap: pretty;`
- **Monospace / Telemetry**: `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace`
  - Always paired with `font-variant-numeric: tabular-nums` on tables, `<dd>`, ports, byte counts, and timings.

---

## 4. Layout, Chrome & Motion

- **Top Chrome 2027 Strip**: Single-line `36px` bar (`#101210` ground), zero multi-line wrapping on `390px` mobile.
- **Sticky Navigation**: `64px` unified header synced 1:1 between Astro (`src/layouts/AxnixLayout.astro`) and Starlight (`wiki/src/theme/overrides/Header.astro`) with custom geometric SVG brand mark.
- **Motion Curve**: `--ease-expo: cubic-bezier(0.16, 1, 0.3, 1)` for card borders, micro-press states (`.ut-press`), reveal transitions (`.ut-reveal`), and the 2px live scanning beam (`.ut-scan-beam`).
- **Accessibility**: Full `prefers-reduced-motion: reduce` support, `:focus-visible` 2px `#2BC400` outline, custom subtle `7px` scrollbars, and `#167800` input caret.

---

## 5. Verification Baseline

- Mechanical craft check (`impeccable detect --json --changed`): **0 findings**
- Desktop (`1440×900`) & Mobile (`390×844`) real browser visual verification across EN/ZH homepage, live 8-panel scan results, Starlight docs portal, and offline audit workbench.
- 33 Playwright E2E regression tests + 10,080-case Go↔TS rule parity + `go test -race ./...`.
