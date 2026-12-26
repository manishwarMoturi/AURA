# Phase 10A revision and Phase 10A+ backend integration: summary

Date: 2026-12-17. Status: **complete. Awaiting your approval** of the revised dashboard design and the backend results. Phase 10B (React) has not started, and no frontend package is installed.

## 1. Design revision (Phase 10A)

| Deliverable | Location |
|---|---|
| Interactive high-fidelity mockup | `reports/phase10_assets/dashboard_midnight_navy_v2.html` |
| Design system, with recomputed contrast | `reports/phase10_ui_ux_design_system.md` |
| Wireframes (shell, 12-column dashboard, other screens) | `reports/phase10_wireframes.md` |
| The other 7 Phase 10 reports, updated | `reports/phase10_*.md` |

**The mockup covers:**
- six views: dashboard, employee profile, multi-agent intelligence, alert review (proposer and independent reviewer), investigation workspace and feedback learning;
- viewport presets for 1920, 1440, 1366, 1024 and 768 px, and a role switcher showing permission-aware navigation.

Headless-Edge renders were checked at 1480 px and 820 px. Every screen carries an "illustrative" label. Aggregate counts mirror the live subset; codes and individual values are generated.

**Theme and layout:**
- **Theme:** Midnight Navy + Electric Blue, as specified. Additions for accessibility:
  - `--primary-strong #2563EB` for filled buttons (white on `#3B82F6` is only 3.68:1);
  - `--text-muted #7C8CA3` for small muted text (`#64748B` fails 4.5:1 on all surfaces);
  - text-safe variants for Device (`#B57BF8`) and Critical (`#F87171`).
- **Dashboard:** five full-width rows on a 12-column grid, as specified:
  1. five KPI cards;
  2. behavioral bubbles (8) and risk overview (4);
  3. activity trends (8) and multi-agent overview (4);
  4. recent alerts (8) and Human-Centered Security (4);
  5. investigations, ATT&CK candidates and NIST advisory (4 + 4 + 4).
- **Bubbles:** one per stored finding (21 / 4 / 17 / 3), a deterministic layout with adaptive radius, and a live overlap count (0) and "showing N of M" line. Unavailable evidence is never drawn.

**Two design findings for your attention:**
1. **Device `#A855F7` and Communication `#3B82F6` are not distinguishable under deuteranopia** (validator ΔE 0.9). The colours are kept as specified. The design never relies on them: clusters are separated and labelled, stack order keeps the two apart, and chips and legends always carry names and icons. Changing one hue is the only full fix; tell me if you want that.
2. **The trend panel is two aligned charts, not one chart with two y-axes.** Assessed employee-days and findings have different scales, and a dual axis would be misleading.

## 2. Backend G1–G7 (Phase 10A+)

| # | Endpoint | Status |
|---|---|---|
| G1 | `GET /api/v1/dashboard/agent-findings` | Implemented, tested |
| G2 | `GET /api/v1/dashboard/agent-trends` | Implemented, tested |
| G3 | `GET /api/v1/investigations` | Implemented, tested |
| G4 | `GET /api/v1/review-queues/summary` | Implemented, tested |
| G5 | `GET /api/v1/dashboard/framework-summary` | Implemented, tested |
| G6 | `/me` permissions (+5 names; no new privilege) | Implemented, tested |
| G7 | `GET /api/v1/candidates/{version}/evaluation` | Implemented, tested |

Every endpoint is read-only, uses the user JWT with RLS and the dataset scope, and has **no service-role fallback**. **No migration** was needed. Details are in `phase10a_plus_backend_implementation.md`.

**Architecture corrections made:**
- **Candidate access:** the route matrix now matches 009 RLS and the existing endpoint. All four roles read; admin reviews.
- **Queues:** G4 uses the same filter function as the queue lists, so a count equals its list.
- **Request budget:** 9 requests on first dashboard load, with no duplicates (the multi-agent panel reuses G1).

## 3. Test results (actual)

| Suite | Pass | Fail | Blocked | Deferred |
|---|---|---|---|---|
| `test_phase10a_plus_api.py`: synthetic (28) + performance (1) + live read-only service key (6) | 36 | 0 | 0 | 1 |
| Offline regression, 26 suites (`run_phase9b_regression.sh`) | all rc = 0 | 0 | unchanged live-only blocks inside suites | unchanged |
| `test_schema_readiness.py` | 12 | 0 | 0 | 0 |

- **Running API:** `/health/ready` reports `schema_009 = ok` and `external_llm = disabled`; the six new paths return 401 without a token.
- **Deferred, not passed:** real-user RLS for the new endpoints, plus the earlier 23 identity-based tests (11 Phase 9 + 12 Phase 9b). All need the Supabase Auth test accounts (Phase 11).
- The 6 live checks used the **service key read-only**, and are not real-user validation.

## 4. Live results used to check the design (read-only)

| Measure | Value |
|---|---|
| Agent findings | behavior 21, device 4, communication 17, file_access 3 |
| Insufficient history | 79 per domain |
| Unavailable or failed | 0 |
| Duplicates | 0 |
| Weekly trend | 28 points; 3 gap weeks (2010-10-25, 2010-11-01, 2010-11-08) |
| ATT&CK units, detection-time | 2 candidate (T1052.001), 13 no-mapping |
| ATT&CK units, retrospective-only | 1 context-only (T1048), 2 no-mapping |
| NIST | 29 employee-day units from 187 stored rows |
| Live candidates | 0 (G7 returns 404 for any version) |

## 5. Performance

From `phase10a_plus_api_performance.md`:
- live G1/G2 base: median 1.89 s cold (6 round trips);
- G5: 0.84 s;
- in-memory warm G1: 15.5 ms;
- 60 s server cache shared by G1 and G2.

An optional read-only `security_invoker` view is proposed, **not applied**, for larger populations.

## 6. Invariance (`phase10a_plus_live_invariance.json`)

Pre- and post-change fingerprints are **identical**:
- 18 live tables, including all 10 reference tables: 16 / 960 / 960 / 671 / 671 / 3,355 / 24 / 12 / 33 / 187;
- 19 model, risk-config and migration files (XGBoost, RF, IF, risk_v1.0 and migrations 001–009);
- audit logs: 1,603 before and after.

No alert, decision, feedback or candidate was created. External LLM calls remain disabled.

## 7. Decisions requested

1. Approve the revised Midnight Navy dashboard design and the mockup, or send changes.
2. Accept the G1–G7 backend results.
3. Device and Communication colour: keep as specified with non-colour encodings, or choose another hue for one of them.
4. Optional: the read-only aggregate view (migration 010 proposal), now or later.
5. Supabase Auth test accounts: create before or during Phase 10B.

Phase 10B will not start until you approve.
