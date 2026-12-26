# AURA Phase 10A (revised): frontend architecture plan

Status: **revised design, awaiting approval.** The technical architecture was conditionally approved. The design uses **Midnight Navy + Electric Blue** and a full-width 12-column dashboard. No React code has been written and no npm package has been installed. Backend gaps G1–G7 are now **implemented** (Phase 10A+, see `phase10a_plus_summary.md`). Models, thresholds, risk_v1.0, migrations and demonstration records are unchanged (verified: `phase10a_plus_live_invariance.json`).

Companion documents:
- `phase10_ui_ux_design_system.md`
- `phase10_wireframes.md`
- `phase10_behavioral_visualization_design.md`
- `phase10_api_integration_matrix.md`
- `phase10_component_architecture.md`
- `phase10_route_and_permission_matrix.md`
- `phase10_dependency_plan.md`
- `phase10_testing_plan.md`
- `phase10_implementation_roadmap.md`

Visual mockup:
- Interactive HTML: `reports/phase10_assets/dashboard_midnight_navy_v2.html`. It covers the dashboard plus employee profile, multi-agent intelligence, alert review (proposer and independent reviewer), investigation workspace and feedback learning, with viewport presets and a role switcher. **All mockup data are illustrative**; aggregate counts mirror the live subset.

## 1. Prerequisite status (Phase 9b)

| Item | Status |
|---|---|
| Migration 009 Revision 4 | Deployed by the user and verified live (`schema_009 = ok`; see `phase9b_schema_readiness_fix.md`). |
| Phase 9b API, analytics and offline learning | Implemented and tested offline. |
| Real-user authorization tests (Phase 9: 11; Phase 9b: 12) | **Deferred.** They need the five Supabase Auth test accounts. Phase 9b security validation is not complete until they pass. Frontend work does not depend on them, but the frontend's end-to-end tests with real identities do (see the testing plan). |

## 2. Design direction (revised)

The brief asks for a polished enterprise security-analytics product: clean, spacious but information-rich, a strong hierarchy and minimal decoration. The revision therefore:

- **Uses the Midnight Navy + Electric Blue theme.** Navy surfaces step from `#0B1120` (background) to `#131D2E` (cards) to `#172842` (elevated). The electric-blue accents are `#3B82F6` and `#38BDF8`. There is no glow or neon border. Details and recomputed contrast are in `phase10_ui_ux_design_system.md`.
- **Uses an expandable, grouped, permission-aware sidebar (232 / 68 px) and a top bar with page title, dataset, date range, employee search, review-queue count, user and role, and sign-out.
- **Lays out the dashboard** as five full-width rows on a 12-column grid:
  1. KPIs;
  2. bubbles (8) and risk overview (4);
  3. trends (8) and multi-agent overview (4);
  4. recent alerts (8) and human-centered security (4);
  5. investigations, ATT&CK candidates and NIST advisory (4 + 4 + 4).
  Layouts are in `phase10_wireframes.md`.
- **Keeps the behavioral bubble clusters** as the central visualization, redrawn in the new theme. There is one cluster per agent domain (Behavior, Device, Communication, File access), never intent categories, and one bubble per stored finding (live: 21, 4, 17 and 3).
- No logo, metric or content is copied from any reference or product. The AURA mark is an original concentric-ring glyph.

## 3. Application structure

The frontend lives in a new `frontend/` folder with its own `package.json`. The root `package.json` (`@supabase/server`, not installed) is not touched.

```
frontend/
  index.html  vite.config.ts  tsconfig.json  .env.example (VITE_API_BASE_URL, VITE_SUPABASE_URL, VITE_SUPABASE_PUBLISHABLE_KEY)
  src/
    main.tsx  App.tsx  router.tsx
    theme/        tokens.css (CSS variables), tailwind theme mapping, severity + domain encodings
    lib/          api client (fetch + bearer + problem+json), queryKeys, auth (Supabase session), format
    api/          typed hooks per resource (generated types from reports/phase9b_openapi.json)
    components/   ui/ (shadcn), shell/, data/ (tables, badges, empty states), charts/, viz/ (bubble clusters)
    features/     dashboard, employees, risk, behavioral, alerts, agents, investigations, review, learning,
                  frameworks, audit, admin, settings
    test/         msw handlers, fixtures (synthetic, labelled), axe helpers
```

## 4. Data flow and security

**Authentication.**
- Supabase JS SDK with the **publishable key only**. It is used for sign-in, session refresh and sign-out.
- The access token is sent to FastAPI as `Authorization: Bearer`.
- The browser never queries Supabase tables or RPCs directly. The service-role secret never reaches the frontend: build-time checks fail the build if any secret-like variable is referenced (see the testing plan).

**Authorization.**
- `GET /api/v1/me` supplies the role, datasets and permissions.
- Navigation and controls are shown according to those permissions. The backend remains the authority, so a 403 is always handled as a result in its own right, not as a crash.

**Caching (TanStack Query).**
- Every query key is prefixed with `user_id` and dataset. On sign-out or user change, the cache is cleared and in-flight queries are cancelled, so one analyst's data never shows to another.

**Mutations.**
- **ETag / If-Match:** the alert's `etag` is sent as `If-Match`. A 412 response causes a refetch and a "changed since you opened it" banner. A 428 response indicates a client bug and is logged.
- **Idempotency:** decision and action submissions carry an `Idempotency-Key` generated once per form open. A retry reuses it, so a replay returns the same decision.
- **Errors:** RFC 9457 `problem+json` responses are mapped to typed UI errors. Server detail is shown only from the sanitized `detail` field.

**External LLMs.** None are called from the frontend. Narratives come only from stored deterministic findings.

**No automatic enforcement.** There are no controls that act on employees. Advisory actions are proposals with independent approval, and their completion is shown as "reported, not verified".

## 5. Data semantics the UI must keep distinct

The UI keeps these concepts separate and never conflates them:
- employees and employee-days;
- assessments and agent findings;
- alerts and decisions;
- operational feedback and simulated feedback;
- the frozen configuration (risk_v1.0) and candidate configurations.

Specific rules:
- A missing assessment is shown as **"Not assessed"**, in grey with a hatched pattern, never as low risk.
- An agent result with `insufficient_history` or `failed` is shown as unavailable, never as "no finding".
- An agent result with status `ok` and strength 0 means "assessed, nothing notable". It is a count, not a bubble.
- Scores carry the stored disclaimer: they prioritise review and are not probabilities of intent.

## 6. Backend gaps G1–G7: implemented (Phase 10A+)

| # | Endpoint | Used by |
|---|---|---|
| G1 | `GET /api/v1/dashboard/agent-findings` | Bubble view, multi-agent overview (`scope_totals`) |
| G2 | `GET /api/v1/dashboard/agent-trends` | Activity trends |
| G3 | `GET /api/v1/investigations` | Recent investigations, investigations page |
| G4 | `GET /api/v1/review-queues/summary` | Human-centered security panel, queue button |
| G5 | `GET /api/v1/dashboard/framework-summary` | ATT&CK and NIST panels |
| G6 | `/me` permissions: `confirm_decisions`, `resolve_disagreements`, `approve_actions`, `review_candidates`, `read_candidates` | Permission-aware navigation and controls |
| G7 | `GET /api/v1/candidates/{version}/evaluation` | Feedback learning, candidate evaluation |

All are read-only, use the user JWT with RLS, and have no service-role fallback. No migration was needed. Contracts are in `phase10_api_integration_matrix.md` §3, and test results (36 pass, 0 fail, 1 deferred) are in `phase10a_plus_test_results.json`.

## 7. Decisions requested

1. Approve the revised design: the Midnight Navy theme, the 12-column dashboard and the interactive mockup.
2. Accept the Phase 10A+ backend results (G1–G7).
3. Confirm the dependency pins, notably react-router 7.18 because local Node is 22.12 (see `phase10_dependency_plan.md`).
4. Decide whether to create the five Supabase Auth test accounts before or during Phase 10B.
5. Optional: approve the proposed read-only aggregate view or RPC for G1/G2 (`phase10a_plus_backend_implementation.md` §6), needed only for larger populations.
