# Behavioral Risk Intelligence: visualization design (Phase 10A, revised)

This is the dashboard's primary analytical panel. It spans 8 of 12 columns in row 2 of the revised Midnight Navy dashboard, and has a full-page version under Behavioral Intelligence. The rendered reference is the interactive mockup `reports/phase10_assets/dashboard_midnight_navy_v2.html`.
- Title: **Behavioral Risk Intelligence**.
- Subtitle: *Explore domain-specific behavioral evidence and unusual activity.*

## 1. What a bubble means

| Element | Encodes |
|---|---|
| One bubble | One **agent finding**: an `agent_results` row with `result_kind = agent`, `status = ok` and `signal_strength > 0`, for one assessed employee-day |
| Group (cluster) | The agent domain (Behavior, Device, Communication, File access). These are **predefined domain groups, not machine-learned clusters**, and are labelled "domain-grouped evidence clusters". |
| Fill color | Domain (design system, section 2) |
| Area | Stored `signal_strength`: radius = `R·√strength` (`d3-scale` `scaleSqrt`, domain [0, 1], range [0, R]) |
| Outline and opacity | Selection (2.5 px light outline) and filter state (non-matching bubbles fade to 12%) |
| Risk band | **Not color-coded on the bubble.** Shown as a text badge with its glyph in the tooltip, the detail strip and the table view |

**Not drawn as bubbles,** but always summarised with counts under the panel:
- assessed with nothing notable (`ok`, strength 0);
- `insufficient_history`;
- `failed`.

A missing result is never drawn as a zero-size bubble.

One employee-day can appear in several domains, so the panel states: *"Counts are agent findings, not unique employees."* No bubble, group or label calls a person malicious, negligent or compromised.

**Real distribution** (live Supabase, read-only, 2026-12-17; 671 assessments × 4 agents):

| Domain | Findings (strength > 0) | Assessed, nothing notable | Insufficient history | Failed |
|---|---|---|---|---|
| Behavior | 21 | 571 | 79 | 0 |
| Device | 4 | 588 | 79 | 0 |
| Communication | 17 | 575 | 79 | 0 |
| File access | 3 | 589 | 79 | 0 |
| **Total** | **45** | **2,323** | **316** | **0** |

All non-zero strengths are at least 0.5; the maximum is 0.99. The clusters are therefore honestly sparse. The design must look intentional with 3 bubbles as well as with 21, and the mockup shows exactly that shape. Its values are illustrative: they are generated to match these counts, not copied from the records.

## 2. Layout algorithm (d3-force, modular)

- **Packages:** `d3-force`, `d3-scale`, and `d3-zoom` only for the full-screen mode. There is no `d3` meta-package and no other visualization library.
- **Groups:** each domain gets an equal column of the plot width. A domain filtered out keeps its column, so layouts stay stable.
- **Forces:**
  - `forceX(columnCenter).strength(0.12)` and `forceY(midY).strength(0.12)`;
  - `forceCollide(r + 2.5).iterations(3)`;
  - a bounding step after each tick clamps each bubble inside its own column and the panel (bounded positioning).
- **Determinism:**
  - bubbles are sorted by (domain, strength desc, assessment id);
  - initial positions come from a golden-angle spiral (`angle = i·2.39996`, `radius = 11·√i`);
  - the simulation runs a fixed number of ticks with `simulation.stop()` and manual `tick(n)`, never a free-running timer;
  - the same data always gives the same picture.
- **Caching:** positions are memoised by `(dataset, date range, filters, data hash)`.
- **Stopped:** the simulation does not keep running after layout. With reduced motion there is no settle animation.
- **Adaptive radius:** `r = k·√strength`. `k` is the largest value for which the busiest domain's total bubble area fits about 42% of its column area, capped at 30 px, with a 3.5 px minimum. Relative areas therefore stay proportional to strength, and sparse domains are never inflated.
- **Verified on the revised mockup** (Midnight Navy v2, headless Edge render, 2026-12-17): 45 bubbles (21 / 4 / 17 / 3, the live distribution shape), 0 overlaps and 0 out of bounds. The overlap count is computed live and displayed under the chart.
- **Dense data:** G1 pages at most 200 findings per request (default 50). The panel shows "Showing N of M matching findings" and offers the table view and pagination for the rest. It never assumes 2,000 bubbles stay readable; above 300 drawn bubbles the panel switches to the table by default.

## 3. Interactions

| Interaction | Behaviour |
|---|---|
| Hover / focus | Tooltip: employee code (mono), activity date, domain, evidence strength (2 dp), risk band badge, one-line finding (≤ 200 characters, stored deterministic text), assessment id. Keyboard focus shows the same content. |
| Click / Enter | Selects the bubble. The detail strip shows the finding with actions: *Open assessment* (`/risk/assessments/:id`), *Agent evidence* (`/agents/:assessmentId`) and *Investigate* (`/investigations/new?employee=…&date=…`, only for users with `run_investigations`). |
| Domain chips | Toggle a single-domain focus. The trend chart below filters in step. |
| Date range | From the global top-bar range, debounced 300 ms. |
| Risk band filter | All, Low, Medium, High, Critical, or Not assessed (only meaningful for bubbles whose assessment is incomplete) |
| Employee filter | Optional employee code, from the search box or a profile link |
| Table view | An accessible alternative: a sortable table (TanStack Table) of the same findings, with the same filters |
| Full screen | A dialog with `d3-zoom` (scale 0.75 to 4); Escape closes it |
| Reset | Clears filters and selection and returns to the cluster view |

**Accessibility:**
- the SVG has `role="group"` and an `aria-label` summary per domain;
- each bubble is a focusable `<g tabindex=0 role="button">` with an `aria-label`, and arrow keys move within a domain;
- the table view is the complete non-visual equivalent.

## 4. Data contract: G1, implemented

`GET /api/v1/dashboard/agent-findings`. Roles: analyst, senior_analyst, admin (`data_reader`). User JWT with RLS plus dataset scope; there is no service-role fallback.

| Parameter | Type | Rule |
|---|---|---|
| `date_from`, `date_to` | date | Optional; `date_to < date_from` returns 422 `invalid_date_range` |
| `domains` | csv of behavior, device, communication, file_access | Invalid returns 422 `invalid_filter` (consensus is not a bubble domain) |
| `employee_id` | uuid | Malformed returns 422; an employee outside scope returns an empty result |
| `bands` | csv of low, medium, high, critical, none | `none` = no band (not assessed) |
| `min_strength` | 0–1, default 0 | Outside the range returns 422 |
| `limit`, `cursor` | 1–200 (default 50), HMAC cursor | Order is `signal_strength` desc, then `id` desc; tampered cursor returns 422 |

**Response (`AgentFindings`):**
- `items[]` with exactly: `id, risk_assessment_id, employee_id, employee_code, activity_date, domain, signal_strength, agent_version, risk_band, assessment_status`. No finding text, evidence or raw data.
- `scope_totals`: per domain and consensus, `{finding, no_finding, insufficient_history, not_available, failed, total}` within datasets and date range, before the other filters.
- `matching_totals`: the same categories after the domain, employee and band filters.
- `matching_findings`: the full bubble population; `displayed`: the items in this page.
- `dedup`: `duplicates_removed` and `excluded_other_scoring_version`. There is one row per (assessment, agent); the newest `created_at`, then `agent_version`, then `id` wins. Only assessments of the current scoring version (`risk_v1.0`) are used.
- `versions`, `definitions`, `cached`, `disclaimer`.

**Status semantics:**
- finding = status `ok` and strength > 0;
- no_finding = status `ok` and strength 0 or null;
- `insufficient_history`, `not_available` and `failed` are separate categories. Unavailable evidence is never a zero finding and never a bubble.

**Live values** (service-key read-only check, 2026-12-17):
- findings: behavior 21, device 4, communication 17, file_access 3;
- no-finding: 571, 588, 575 and 589;
- insufficient history: 79 per domain;
- unavailable or failed: 0;
- consensus: 592 no-finding and 79 insufficient history;
- 0 duplicates.

## 5. Activity trend: G2, implemented

`GET /api/v1/dashboard/agent-trends?bucket=day|week` takes the same filters as G1. The day bucket allows at most 92 days and the week bucket at most 728; beyond that the call returns 422 `window_too_large`.

Each point has:
- `period_start`, `period_end` (ISO week, Monday);
- `risk_assessments` and `assessed_employee_days` (complete + incomplete), the denominators;
- `assessment_status`;
- `findings` per domain;
- `employee_days_with_findings`;
- `agent_results_insufficient_history` and `agent_results_unavailable_or_failed`.

Periods with no stored assessment are **not emitted**. They are listed in `periods_without_data` and drawn as hatched gaps, never as zero. Live: 28 weekly points, with 2010-10-25, 2010-11-01 and 2010-11-08 as gaps.

**Rendering:** two vertically aligned charts share the x-axis:
1. assessed employee-days, a line with its own axis;
2. findings, stacked bars with their own axis.

There is never a dual y-axis. The stack order is Behavior, Device, File access, Communication, so Device and Communication (which are not separable under deuteranopia) are never adjacent.

## 6. States

| State | Display |
|---|---|
| Loading | Skeleton in the shape of four column glyphs |
| Empty (no findings in range) | "No agent findings in this range", plus the three "not shown" counts |
| Error / 403 | A typed message. The panel never falls back to cached data from another user. |
| G1 unavailable (error or schema) | "Behavioral findings are temporarily unavailable." No mock data in production builds; counts are never shown as 0. |
