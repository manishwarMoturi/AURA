# Phase 10A (revised): wireframes

These are low-fidelity layouts. The high-fidelity reference is the interactive mockup `reports/phase10_assets/dashboard_midnight_navy_v2.html`. It covers the dashboard, employee profile, multi-agent intelligence, alert review (proposer and independent-reviewer views), investigation workspace and feedback learning, with viewport presets for 1920, 1440, 1366, 1024 and 768 px and a role switcher. Every number in the mockup and below is **illustrative**. Aggregate counts mirror the live subset; codes and individual values are generated.

The dashboard uses **full-width rows on a 12-column grid**.

## 1. Application shell

```
┌ Sidebar 232 px (68 collapsed) ┐┌ Top bar 60 px ───────────────────────────────────────────────────────────────┐
│ ◎ AURA  Insider Risk Intell.  ││ Page title   [cert_r4.2 ▾] [2010-06-14 – 2011-01-16] [🔍 employee…]  [✓24] RK role [⇥] │
│ OVERVIEW                      │└───────────────────────────────────────────────────────────────────────────────┘
│  Dashboard · Employees        │
│  Risk Analytics               │  content (24 px padding, 20 px gaps)
│  Behavioral Intelligence      │
│ SECURITY OPERATIONS           │
│  Alerts (24) · Multi-Agent    │
│  Investigations               │
│  Human-Centered Security      │
│ INTELLIGENCE AND GOVERNANCE   │
│  Feedback Learning            │
│  Threat Frameworks · Audit    │
│ SYSTEM  Administration        │
│         Settings              │
│ [⇤ Collapse sidebar]          │
└───────────────────────────────┘
```

Navigation is permission-aware (`/me` permissions; see `phase10_route_and_permission_matrix.md`). An auditor sees Feedback Learning, Threat Frameworks, Audit Logs and Settings only. Administration appears for admin only. The review-queue button shows the G4 `open_alerts` count and opens the review queues.

## 2. Dashboard (12-column grid, full-width rows)

```
Row 1  ┌ Total employees ┐┌ Employee-days w/ activity ┐┌ Risk assessments ┐┌ Open alerts ┐┌ High & critical ┐
       │ 16              ││ 960                        ││ 671              ││ 24          ││ 13              │   5 KPI cards
       └─────────────────┘└────────────────────────────┘└──────────────────┘└─────────────┘└─────────────────┘
Row 2  ┌ Behavioral Risk Intelligence (8) ──────────────────────────┐┌ Risk Assessment Overview (4) ──┐
       │ [Behavior 21][Device 4][Communication 17][File access 3]   ││ Low        ███████████ 542/671 │
       │ [Risk band ▾]           [Reset][Table view][Fullscreen]    ││ Medium     █ 38/671            │
       │  Behavior   Device   Communication   File access           ││ High       ▏10/671  Critical 3 │
       │   ●●●●       ●●         ●●●●●            ●●                ││ Not assessed ▌78/671           │
       │   ●●●●●      ●●         ●●●●             ●                 ││ Coverage: complete 592 / inc 79│
       │ Showing 45 of 45 matching findings · unavailable 0         ││ "Not assessed" is never low    │
       │ [selected finding strip → Open assessment]                 │└────────────────────────────────┘
       └────────────────────────────────────────────────────────────┘
Row 3  ┌ Behavioral Activity Trends (8) ────────────────────────────┐┌ Multi-Agent Intelligence (4) ──┐
       │ Assessed employee-days per week (line, own axis)           ││ Behavior  ▌▬▬▬▬▬▬▬▬▬▬▨  21     │
       │ Agent findings per week (stacked bars, own axis)           ││ Device    ▏▬▬▬▬▬▬▬▬▬▬▨   4     │
       │ hatched weeks = no stored assessments (gap, not zero)      ││ Comm.     ▌▬▬▬▬▬▬▬▬▬▬▨  17     │
       └────────────────────────────────────────────────────────────┘│ File      ▏▬▬▬▬▬▬▬▬▬▬▨   3     │
                                                                     │ Consensus coverage 592 / 671   │
                                                                     └────────────────────────────────┘
Row 4  ┌ Recent alerts (8) ─────────────────────────────────────────┐┌ Human-Centered Security (4) ───┐
       │ Employee │ Activity date │ Source │ Band │ Score │ Status │ ││ Awaiting review            24  │
       │ EMP-07   │ 2010-11-22    │ Risk e.│ Crit │ 88.4  │ Open   │ ││ Pending confirmation*       0  │
       │ …                                                       →  ││ Disagreements*              0  │
       └────────────────────────────────────────────────────────────┘│ Advisory actions            0  │
                                                                     │ * senior_analyst / admin only  │
                                                                     └────────────────────────────────┘
Row 5  ┌ Recent investigations (4) ┐┌ ATT&CK candidate mappings (4) ┐┌ NIST advisory recommendations (4) ┐
       │ EMP-07 2010-11-22 Retro.  ││ T1052.001  2 candidates        ││ SP 800-53 Rev. 5   ███████ 18      │
       │ EMP-07 2010-11-22 Det.    ││ T1048  1 context (retro only)  ││ CSF 2.0            ████ 9          │
       └───────────────────────────┘└────────────────────────────────┘└────────────────────────────────────┘
```

**Two-chart trend panel:** the brief asked for stacked domain bars plus a separate line for assessed employee-days. The two measures have different scales, so they are drawn as two vertically aligned charts sharing the x-axis, each with its own labelled y-axis. A single chart with two y-axes was avoided because it misleads.

**Data sources per panel** (all from the API; see `phase10_api_integration_matrix.md`):

| Row | Panel | Endpoint |
|---|---|---|
| 1 | KPI cards | `GET /dashboard/summary` |
| 2 | Bubbles | G1 `GET /dashboard/agent-findings` |
| 2 | Risk overview | `GET /dashboard/summary` |
| 3 | Trends | G2 `GET /dashboard/agent-trends?bucket=week` |
| 3 | Multi-agent | G1 `scope_totals` (same response as the bubbles) |
| 4 | Recent alerts | `GET /alerts?limit=6` |
| 4 | Human-Centered Security | G4 `GET /review-queues/summary` |
| 5 | Investigations | G3 `GET /investigations?limit=4` |
| 5 | ATT&CK and NIST | G5 `GET /dashboard/framework-summary` |

### Responsive behaviour

| App width | Layout |
|---|---|
| ≥ 1440 (1920 × 1080, 1440 × 900) | As drawn: 5 KPIs across, 8 + 4 rows, 4 + 4 + 4 in row 5. Content max width is unconstrained; at 1920 the bubble panel grows and the layout recomputes. |
| 1366 × 768 | Same rows with 16 px gaps, KPI value 26 px, date range shows the start field only (end in a popover). |
| 1101–1200 | KPIs 3 + 2; every 8 + 4 pair stacks to full width (the bubble panel first). |
| Tablet ≤ 1100 (1024) | Sidebar collapses to the 68 px icon rail. Dataset, date range and search move into a "Filters" sheet. |
| Tablet ≤ 820 (768) | KPIs 2 across; all panels full width; radio grids become one column; tables scroll inside their card. |

## 3. Employee behavioral profile

```
[← Employees]  EMP0007 · Dept/role (from LDAP fields, may be blank)          [Investigate ▸]
┌ Latest risk ─────────┐┌ Risk history (daily vs accumulated, bands) ───────────────────────┐
│ Daily 44.8 · Acc 51.2││ line chart + band strip; gaps for not-assessed days                │
│ ● Medium · risk_v1.0 │└────────────────────────────────────────────────────────────────────┘
└──────────────────────┘
Tabs: [Overview] [Baselines] [Agent findings] [SHAP] [Memory] [Alerts] [Reviews]
 Baselines: metric | today | own median | MAD z | window (7/14/30/90) | completeness
 Agent findings: 4 domain cards (status, strength, finding, missing info) + consensus card
 SHAP: horizontal bars, feature → contribution; caption "model attribution, not proof of intent"
```

There are no photos and no invented personal details. The employee is identified by code, plus LDAP fields where present.

## 4. Human-centered analyst review workspace (split panel)

```
┌ Alert EMP0004 · 2010-10-19 · XGBoost flag · Under review · ETag ✓ ──────────────── [Urgent senior review] ┐
│ LEFT (evidence, scrolls)                         │ RIGHT (decision, sticky)                               │
│ ▸ Risk assessment  daily 71.2 · ▲ High · v1.0    │ Outcome   (•) False positive ( ) Benign explained       │
│ ▸ SHAP contributions                             │           ( ) True positive   ( ) Needs more info       │
│ ▸ Behavioral deviations (own baseline)           │ Target    [Close benign ▾]  → routine (one analyst)     │
│ ▸ Agent findings  Behavior · Device · Comm · File│ Reason    [expected_job_duty ▾]                         │
│ ▸ Investigation evidence (detection-time first)  │ Rationale [ textarea, 20–4000 chars        ] 0/4000     │
│ ▸ ATT&CK candidates (not confirmed attacks)      │ Evidence  ☑ risk_assessment ☑ detection ☐ timeline …   │
│ ▸ NIST recommendations (advisory)                │ ⓘ Escalation / policy violation needs an independent   │
│ ▸ Similar reviewed incidents (authorised)        │   senior confirmation before it takes effect.          │
│                                                  │ [Submit decision]                                       │
│                                                  │ History: submitted → pending → confirmed (timeline)     │
└──────────────────────────────────────────────────┴─────────────────────────────────────────────────────────┘
```

The right panel changes with the chosen outcome and target:
- **Escalate or confirm a violation:** the panel shows "Requires independent confirmation". The minimum evidence rule (≥ 2 references, one detection-time core reference) is checked on the client with Zod and enforced by the server.
- **After submitting a two-person decision:** the state is **Pending confirmation** (amber clock), never "Done". The alert keeps its status until confirmed.

## 5. Independent confirmation (senior reviewer)

```
┌ Pending confirmation · proposed by analyst_a (not you) · content hash 3f2a…  · evidence unchanged ✓ ┐
│ Proposal: True positive → Escalate · reason corroborated_multi_source · rationale (full text)       │
│ Evidence snapshot: detection-time [3]  retrospective [1] (labelled post-assessment)                  │
│ Verdict  ( ) Confirm  ( ) Reject  ( ) Disagree → alternative outcome/target + reason                 │
│ Rationale [ … ]                                             [Submit review]                          │
└──────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- The proposer sees the same view read-only, with "You cannot confirm your own decision".
- If the server returns 412 (stale evidence), the view shows "Evidence changed: void as stale and re-review".

## 6. Disagreement resolution (third reviewer)

The view shows the proposer's position and the reviewer's position side by side, with the resolution form below them.
- The resolver must be independent of both, which the server enforces.
- A consequential resolution must match one of the two positions; the form restricts the options to match.
- There is no AI suggestion and no voting.

## 7. Investigation workspace

```
[EMP0011] [2010-10-26] Mode (•) Detection-time ( ) Retrospective  Window −3/+3  [Run] [Save]
┌ Timeline (virtualised) ──────────────────────────────────┐ ┌ ATT&CK candidates ┐
│ 08:02 ⎆ Logon PC-xxx   observed                          │ │ T1052.001 candidate│
│ 21:14 🔌 USB connect   observed ─┐ inferred association   │ │ limitations…      │
│ 21:20 📄 File copy ×14 observed ─┘ (same PC, in window)   │ └───────────────────┘
│ ── assessment cutoff ───────────────────────────────────  │ ┌ NIST (advisory) ──┐
│ +1d  ✉ External email  POST-ASSESSMENT (retrospective)   │ │ MP-7, IR triage    │
└──────────────────────────────────────────────────────────┘ └───────────────────┘
```

Each event is labelled as observed, inferred, ambiguous or post-assessment, using an icon and a text tag.

## 8. Multi-agent intelligence (React Flow)

```
[Assessment context] → [Behavior] [Device] [Communication] [File access] → [Evidence validation] → [Consensus] → [Case summary]
```

- Node color follows the domain. Each node shows its status and strength, with a click-through to the finding.
- Unavailable agents use a dashed outline with "insufficient history".
- The case summary is deterministic text, with no LLM conversation and no invented reasoning.

## 9. Feedback learning

| Section | Content |
|---|---|
| **Operational analytics** | Review coverage, outcome distribution, false-positive reasons, agreement statistics. Shows "No data" until reviews exist. |
| **Offline research (simulated feedback)** | Visually separated by a dashed border and a "SIMULATED, offline only" ribbon. The noise experiment chart is per noise level and type, with seed bands. |
| **Configurations** | risk_v1.0 (frozen, deployed); candidates (research_only / do_not_promote); approval history. There is **no activate button**. |
