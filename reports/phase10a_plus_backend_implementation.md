   # Phase 10A+: backend implementation of G1–G7

   Date: 2026-12-17. Scope: seven read-only API additions for the revised dashboard. No migration, no Supabase write, no model or threshold change, and no external LLM call. External calls stay disabled (`AURA_EXTERNAL_LLM_ALLOWED=false`; readiness reports `external_llm: disabled`).

   ## 1. Files

   | File | Change |
   |---|---|
   | `backend/api/data/dashboard_gateway.py` | **New.** Bounded keyset scans; G1/G2 base data with de-duplication; status categorisation; G2 `trend_points`; G5 `framework_counts`; concurrent `run_counts` |
   | `backend/api/routers/dashboard_ext.py` | **New.** Routes for G1, G2, G3, G4 and G5, with validation, cache and definitions |
   | `backend/api/schemas/models.py` | **Added** `StatusTotals`, `AgentFindingItem`, `AgentFindings`, `AgentTrendPoint`, `AgentTrends`, `InvestigationSummary`, `InvestigationPage`, `QueueCount`, `QueueSummary`, `FrameworkSummary` and `CandidateEvaluation` |
   | `backend/api/routers/review.py` | `queue_source()` is now shared by the queue list and the G4 summary (the list behaviour is unchanged and its suites pass). Adds `candidate_review_status()` and the G7 route `GET /candidates/{version}/evaluation`, with `_withhold_paths()` |
   | `backend/api/routers/core.py` | G6: five permission names added, mirroring existing rules |
   | `backend/api/main.py` | `dashboard_ext.router` registered **before** the review router, so `/review-queues/summary` is matched before `/review-queues/{queue}` |
   | `backend/api/data/backend.py` | Test-only `MemoryBackend` RLS simulation now mirrors 009's policy for `security_action_templates`, `risk_config_candidates` and `candidate_reviews` (`aura_current_role() is not null`). The PostgREST path is unchanged. |
   | `scripts/test_phase10a_plus_api.py` | **New** test suite |
   | `scripts/phase10a_plus_invariance.py` | **New** read-only pre/post fingerprinting |

   ## 2. Security properties (all endpoints)

   - **Authentication:** verified Supabase JWT (the existing JWKS verifier). No token returns 401 (verified on the running server for all six new paths).
   - **Authorization:**
   - G1–G5 use `data_reader` (analyst, senior_analyst, admin). Auditors get 403 `role_not_permitted`, and accounts without datasets get 403 `no_datasets`.
   - G7 uses exactly the roles of the existing `GET /candidates/{version}` (data roles plus auditor), which matches 009's RLS policy.
   - **Database identity:** every query runs on a per-request **user** client (`user_db`), so RLS applies. There is no service-role fallback anywhere in the new code. The only service-key use is the existing schema-readiness check, which G4 reads to decide whether 009 queues are available.
   - **Dataset scope:** every employee-scoped query is filtered by `employee_id in (scoped ids)` on top of RLS. An employee or dataset outside the scope yields an empty result (G1–G3, G5); it is not an error that reveals existence.
   - **Field allow-lists:**
   - G1 items carry 10 fields, with no finding text and no evidence.
   - G3 returns metadata and counts, with no `items`, `patterns` or raw events.
   - G7 replaces path-like strings with `[path withheld]`.
   - **No new privileges:** the G6 names are UI metadata; tests confirm that the corresponding mutations are still refused to other roles.
   - **No activation:** G7 returns `activation: "not_supported"`. POST `/candidates/{v}/activate` and `/publish` do not exist (404/405 in tests).
   - **Caching:**
   - G1, G2 and G5 cache by (datasets, filters, scoring version) for 60 s. The cache is shared only between callers with identical dataset scope, and RLS outcomes are identical for them.
   - G4 depends on the caller's identity (independence rules), so it is **never cached**.
   - The cache is bounded at 256 entries.

   ## 3. Semantics decided in this phase

   1. **Agent status categories (G1, G2):**
      - `finding` means status `ok` with strength > 0;
      - `no_finding` means status `ok` with strength 0 or null;
      - `insufficient_history`, `not_available` and `failed` are separate.
      Unavailable or failed evidence is never a zero finding and never a bubble.
   2. **De-duplication:** only assessments of `current_scoring_version` (risk_v1.0) are used. There is one agent row per (assessment, agent), keeping the newest `created_at`, then `agent_version`, then `id`. Counts of removed and excluded rows are returned (live: 0 and 0).
   3. **Totals:**
      - `scope_totals`: datasets and date range only, all domains and consensus;
      - `matching_totals`: after the domain, employee and band filters, all strengths;
      - `matching_findings`: all filters, including `min_strength`;
      - `displayed`: items in this page.
   4. **Trends (G2):**
      - the denominator is stored assessments; `assessed_employee_days` = complete + incomplete;
      - periods without assessments are omitted and listed in `periods_without_data`;
      - the week bucket is the ISO week, starting Monday.
   5. **Framework counting (G5):**
      - unit = employee-day × technique (or recommendation);
      - a technique held by any detection-time investigation of that day counts once as detection-time, with its strongest status (candidate_mapping > context_only > no_mapping);
      - otherwise it counts once as retrospective-only;
      - raw stored rows are reported separately. Candidates are never called confirmed.
   6. **Queue counts (G4):**
      - the same filters as the list (shared function), so count = list length (tested for four roles);
      - if 009 is not ready, the 009 queues report `status: unavailable` with `count: null`, while `open_alerts` is still counted;
      - a failed count is reported as unavailable, never as 0.
   7. **Candidate evaluation (G7):** served from the stored, hashed candidate row only. The offline noise experiment is **not served** (`noise_experiment.served = false`), and the UI shows it from a labelled static export.

   ## 4. Route-matrix correction

   The earlier matrix showed analysts "read" and auditors "hidden" for candidate evaluation. Both the database (009 RLS) and the existing candidate detail endpoint let all four roles read candidates. G7 follows that rule, so the matrix is corrected (`phase10_route_and_permission_matrix.md`). Restricting evaluation details to seniors would require changing the RLS policy, which is a migration and is not approved, so it is not done.

   ## 5. Tests

   | Suite | Result |
   |---|---|
   | `scripts/test_phase10a_plus_api.py` | **36 pass, 0 fail, 0 blocked, 1 deferred.** 28 synthetic, 1 synthetic performance, 6 live read-only (service key, **not** real-user RLS), 1 deferred: real-user RLS for G1–G5/G7 (Phase 11) |
   | Offline regression (`run_phase9b_regression.sh`, 26 suites) | **All rc = 0.** Includes `test_phase9b_api_sql` (35 pass, 2 deferred, on the real 009 SQL in local PostgreSQL), API auth, authorization, endpoints and contracts |
   | `scripts/test_schema_readiness.py` | 12 pass, 0 fail |
   | Running server | `/health/ready`: status ok, `schema_009` ok, external_llm disabled; the six new paths return 401 without a token |

   OpenAPI was regenerated: `reports/phase10a_plus_openapi.json` (55 paths). `phase9b_openapi.json` and `phase9_openapi.json` were refreshed by the contracts suite.

   Real-user validation remains **deferred**: 11 Phase 9, 12 Phase 9b and the new G-endpoint RLS checks, all for Phase 11. Synthetic and service-key checks are not reported as real-user validation.

   ## 6. Optional database proposal (NOT applied, needs approval)

   No index or migration is needed at the current scale: 671 assessments and 3,355 agent rows, served in 6 round trips. Existing indexes cover the scans: `idx_ar_employee_date`, `idx_ra_employee_date`, `idx_it_employee_date`, `idx_am_employee` and `idx_sr_employee`.

   For a production-size population, G1 and G2 would move their Python aggregation into the database. The proposal is a read-only, **security invoker** view. It would run with the caller's privileges, so the existing RLS on `agent_results` and `risk_assessments` would still apply:

   ```sql
   -- PROPOSAL ONLY (would be migration 010); not executed.
   create or replace view public.v_agent_findings_current
   with (security_invoker = true) as
   select distinct on (ar.risk_assessment_id, ar.agent_name)
         ar.id, ar.risk_assessment_id, ar.employee_id, ar.activity_date, ar.agent_name, ar.agent_version,
         ar.result_kind, ar.status, ar.signal_strength, ra.risk_band, ra.assessment_status, ra.scoring_version
   from public.agent_results ar
   join public.risk_assessments ra on ra.id = ar.risk_assessment_id and ra.scoring_version = ar.scoring_version
   order by ar.risk_assessment_id, ar.agent_name, ar.created_at desc, ar.agent_version desc, ar.id desc;
   grant select on public.v_agent_findings_current to authenticated;   -- RLS of the base tables applies
   ```

   **Impact:**
   - no table change and no data change;
   - G1 could filter, count and page in SQL, reducing 6 round trips to 2 and removing the 60,000-row scan cap;
   - the rollback is `drop view`.

   It is not needed for Phase 10B on the 16-employee subset.

   ## 7. Invariance

   `reports/phase10a_plus_live_invariance.json` shows that pre- and post-change fingerprints are identical for 18 live tables and 19 model, configuration and migration files. The fingerprint is the SHA-256 of every row, all columns, ordered by key.

   The audit log count is unchanged (1,603 → 1,603), because every check was read-only.

   | Table | Rows (reference = actual) |
   |---|---|
   | employees | 16 |
   | daily_activity_features | 960 |
   | behavioral_memory | 960 |
   | detection_results | 671 |
   | risk_assessments | 671 |
   | agent_results | 3,355 |
   | alerts | 24 |
   | investigation_timelines | 12 |
   | attack_mappings | 33 |
   | security_recommendations | 187 |

   Also fingerprinted and unchanged: behavioral_baselines, analyst_feedback (0), risk_scoring_config, risk_config_candidates (0), candidate_reviews, alert_decisions, security_actions and aura_user_access.
