# AURA design system: Midnight Navy + Electric Blue (Phase 10A revision)

Status: **revised for approval.** Every contrast figure below was computed for this theme on 2026-12-17.

- **High-fidelity reference:** `reports/phase10_assets/dashboard_midnight_navy_v2.html` (interactive, illustrative data).
- **Design principles:** clean, spacious but information-rich, strong hierarchy, minimal decoration. There is no glow, no neon border and no decorative gradient on surfaces. The only gradient is in the logo mark.

## 1. Colour tokens

Tokens are CSS variables in `frontend/src/theme/tokens.css`, mapped one-to-one to Tailwind theme keys (`bg-surface-card`, `text-fg-secondary`, …). Components never hardcode hex values.

### Surfaces and text

| Token | CSS variable | Value | Use |
|---|---|---|---|
| Main background | `--bg` | `#0B1120` | App background |
| Sidebar | `--sidebar` | `#080F1C` | Navigation rail |
| Card | `--card` | `#131D2E` | Panels and cards |
| Elevated | `--elevated` | `#172842` | Popovers, selected rows, inner tiles |
| Border | `--border` | `#26354D` | Card and table dividers (decorative) |
| Border, strong | `--border-strong` | `#3A4D6B` | Input borders and focusable control outlines (added; see §2) |
| Primary accent | `--primary` | `#3B82F6` | Active indicators, links on dark, chart primary |
| Primary, strong | `--primary-strong` | `#2563EB` | Filled primary buttons with white text (added; see §2) |
| Secondary accent | `--secondary` | `#38BDF8` | Links, KPI icons, single-series lines |
| Primary text | `--text` | `#F1F5F9` | Body and headings |
| Secondary text | `--text2` | `#94A3B8` | Labels, captions, axis titles |
| Muted | `--muted` | `#64748B` | **Non-text only:** icons, disabled state, "not assessed" fills |
| Muted text | `--text-muted` | `#7C8CA3` | Small muted text (added; see §2) |
| Hover surface | `--hover` | `#1A2B44` | Row and nav hover |
| Selected surface | `--selected` | `#1E3A5F` | Current nav item, pressed toggles |
| Focus | `--focus` | `#60A5FA` | 2 px focus ring, 2 px offset, on every focusable element |

### Agent domain colours (identity, never severity)

| Domain | Fill | Text-safe variant | Icon (Lucide) |
|---|---|---|---|
| Behavior | `#22D3EE` | same | `activity` |
| Device | `#EC4899` (Phase 10B; was `#A855F7`) | `#F472B6` | `usb` |
| Communication | `#3B82F6` | `#60A5FA` | `mail` |
| File access | `#F97316` | `#FB923C` | `file` |
| Consensus | `#2DD4BF` | same | `layers` |

### Risk severity colours (state; always with a label and a dot)

| Band | Fill | Text-safe variant |
|---|---|---|
| Low | `#22C55E` | `#4ADE80` |
| Medium | `#EAB308` | `#FACC15` |
| High | `#F97316` | `#FB923C` |
| Critical | `#EF4444` | `#F87171` |
| Not assessed | `#64748B` | `#A3AFC2`, plus a hatched pattern where it is a fill |

High and File access share `#F97316`, as specified. They never appear in the same encoding: severity appears only as a badge with its word ("High"), domain only as a cluster, chip or legend with its name and icon.

## 2. Contrast (WCAG 2.2, recomputed for this theme)

Relative-luminance contrast ratios, computed with the WCAG formula (script in this session; values rounded down to two decimals).

| Foreground | on `--bg` | on `--card` | on `--elevated` | on `--selected` |
|---|---|---|---|---|
| Text `#F1F5F9` | 17.19 | 15.42 | 13.51 | 10.50 |
| Secondary text `#94A3B8` | 7.34 | 6.59 | 5.77 | 4.49 |
| Muted `#64748B` | 3.96 | **3.55** | **3.11** | **2.42** |
| Muted text `#7C8CA3` (added) | 5.50 | 4.94 | 4.33 | 3.36 |
| Primary `#3B82F6` | 5.12 | 4.59 | **4.02** | **3.13** |
| Secondary `#38BDF8` | 8.79 | 7.89 | 6.91 | 5.37 |
| Focus `#60A5FA` | 7.41 | 6.65 | 5.82 | 4.52 |
| Behavior `#22D3EE` | 10.42 | 9.35 | 8.19 | 6.36 |
| Device `#EC4899` | 5.34 | 4.79 | **4.20** | **3.26** |
| Device text `#F472B6` | 7.11 | 6.38 | 5.59 | 4.34 |
| Communication `#3B82F6` | 5.12 | 4.59 | 4.02 | 3.13 |
| File / High `#F97316` | 6.72 | 6.03 | 5.28 | 4.10 |
| Consensus `#2DD4BF` | 10.12 | 9.08 | 7.95 | 6.18 |
| Low `#22C55E` | 8.26 | 7.42 | 6.50 | 5.05 |
| Medium `#EAB308` | 9.82 | 8.81 | 7.72 | 6.00 |
| Critical `#EF4444` | 5.00 | **4.49** | **3.93** | **3.06** |
| Critical text `#F87171` | 6.81 | 6.11 | 5.35 | 4.16 |
| Border `#26354D` | 1.52 | 1.37 | 1.20 | 1.07 |

White on `--primary` `#3B82F6` is **3.68** (fails 4.5:1). White on `--primary-strong` `#2563EB` is **5.17**.

**Rules derived from these numbers:**
1. `--muted #64748B` fails 4.5:1 as small text on every surface, so it is used only for non-text marks (≥ 3:1 on `--bg` and `--card`). Small muted text uses `--text-muted #7C8CA3`.
2. Filled primary buttons use `--primary-strong` with white text. `#3B82F6` stays the accent for indicators, links on `--bg`/`--card`, and chart marks.
3. Device pink and Critical red are used as **fills only** on `--elevated`/`--selected`. Text in those hues uses the text-safe variants (`#F472B6`, `#F87171`); on `--selected` it uses `--text` (rule 4).
4. Nothing coloured is placed as small text on `--selected`. Selected rows keep `--text`.
5. `--border` (1.37:1) is decorative. Inputs and other controls whose boundary must be visible use `--border-strong`.
6. The focus ring `#60A5FA` is at least 4.5:1 on every surface, above the 3:1 non-text requirement.

### Categorical palette check (domain colours)

`dataviz/scripts/validate_palette.js`, dark mode, surface `#131D2E`, **re-run on 2026-12-18 after the Device change to `#EC4899`**:

| Check | Phase 10A (`#A855F7`) | Phase 10B (`#EC4899`) |
|---|---|---|
| Contrast vs surface | PASS | PASS (all ≥ 3:1) |
| Chroma floor | PASS | PASS |
| Normal-vision separation (adjacent) | PASS (worst ΔE 16.3) | PASS (worst Communication ↔ Device, ΔE 29.6) |
| CVD separation (adjacent order) | **FAIL**: Communication ↔ Device, ΔE 0.9 deutan | **PASS**: worst Device ↔ Behavior, ΔE 14.5 deutan; tritan 31.9 |
| CVD separation (all pairs) | not run | **WARN**: Consensus `#2DD4BF` ↔ Behavior `#22D3EE`, ΔE 6.6 deutan, 2.2 tritan |
| Lightness band | FAIL (Behavior, File access, Consensus too bright) | FAIL (unchanged; those three colours are fixed by the brief) |

The Device change removes the blocking colour-vision failure. Two known limits remain, both from colours fixed by the brief:
- **Consensus vs Behavior** are close for deuteranopia and tritanopia. They never share an encoding: Consensus is not a bubble cluster or a trend-stack segment; it appears only in the multi-agent panel with its own label and the `layers` icon.
- **Lightness band:** the three bright colours stand out more than the others. Marks are thin and labelled, so this affects emphasis, not identification.

Identity therefore never relies on colour alone:
- **Bubble view:** each domain is a separate, labelled cluster in a fixed position with an icon. Identity comes from position and label.
- **Stacked trend bars:** fixed stack order Behavior, Device, File access, Communication, with 2 px gaps, a legend, tooltips and a table view.
- **Chips, legends and badges:** always carry the domain name and icon.
- **Print / forced colours:** a pattern fill per domain is planned for Phase 10C charts.

## 3. Typography

| Role | Font | Size / weight | Notes |
|---|---|---|---|
| Page title | Inter | 18 / 600 | Top bar |
| Card title | Inter | 15 / 600 | |
| Body | Inter | 14 / 400, line-height 1.45 | Minimum body size; no text below 11.5 px |
| Labels, captions | Inter | 12–13 / 500 | `--text2` |
| KPI value | Inter | 30 / 650, tabular numerals | 26 at ≤ 1400 px |
| Identifiers, dates, versions, hashes | JetBrains Mono | 12.5 / 400 | Employee codes, `risk_v1.0`, ETags |

Fonts are self-hosted in Phase 10B (`@fontsource/inter`, `@fontsource/jetbrains-mono`); there are no third-party font requests. The fallback stack is `"Segoe UI", system-ui`.

## 4. Spacing, radius, elevation, motion

- **Spacing:** a 4 px base unit. Grid and card gaps are 20 px (16 px at ≤ 1400 px). Card padding is 18 × 20 px. Content padding is 24 px.
- **Radius:** 8 px for cards, 6 px for controls, and full radius for pills and chips.
- **Elevation:** borders and surface steps, not shadows. A single shadow is used only for popovers and tooltips.
- **Motion:** 150 ms colour and opacity transitions. The bubble layout is computed and then drawn statically (no animated simulation). `prefers-reduced-motion` removes all transitions.

## 5. Components (visual rules)

- **Sidebar:** 232 px expanded and 68 px collapsed. Four groups with uppercase 11 px headings. The active item has `--selected` with a 3 px `--primary` indicator. In collapsed mode, labels become tooltips.
- **Top bar:** 60 px tall. Page title, dataset select, date range, employee search, review-queue button with count, user (name and role) and sign-out. Below 1100 px, dataset, date and search move into a filter sheet opened from a "Filters" button.
- **KPI card:** a Lucide icon in a 30 px tile, name, value and description. The whole card links to its page. There is no percentage change unless a valid comparison period exists, and none does today.
- **Badges:**
  - Risk badge: dot, word and band colour.
  - Status pill: neutral (`--elevated`), ok (green tint) or warning (amber tint).
  - "Candidate" ATT&CK mappings use the neutral pill and are never red.
- **Tables:** 13 px text, 12 px headers in `--text2`, row hover `--hover`, right-aligned tabular numbers, mono identifiers.
- **Empty states:** five distinct kinds:
  - `no_data`: nothing stored;
  - `zero`: a real zero;
  - `unavailable`: schema not ready or query failed;
  - `forbidden`;
  - `not_yet_available`.
  None of them is drawn as 0 unless it is a real zero.
- **Banners:** info (sky), warning (amber) and blocking (red), each with an icon. Disclaimers use the left-rule note style, not banners.

## 6. Do and do not

| Do | Do not |
|---|---|
| Show "Not assessed" in grey with its word | Show a missing assessment as Low or 0 |
| Show domain identity with position, name and icon | Rely on Device vs Communication colour alone |
| Show stored scores exactly as persisted | Recompute or round scores to look different |
| Label candidate mappings "candidate", in neutral colour | Colour candidates red or call them attacks |
| Keep disclaimers next to scores, SHAP and agent strengths | Hide disclaimers in a footer |
