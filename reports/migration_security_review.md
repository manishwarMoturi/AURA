# AURA: migration security review (revision 2)

**Scope:** `backend/database/migrations/001_initial_schema.sql`, `002_vector_memory.sql` and `003_security_policies.sql`, plus the Python layer that uses them.

**Deployment status:** none of the three migrations has been applied to the live Supabase project. A live check on 2026-12-15 found all 9 AURA tables missing. Because they were never deployed, the three files were **corrected in place**, as Task 1.7 allows, and no corrective `004_*.sql` was created. Once the files are deployed, any later change must go in a new numbered migration.

**Execution order:** 001 → 002 → 003. Each file can be run again safely: the validator re-applies all three and they still pass.

## 1. Corrections, by task

| Task | Problem found in revision 1 | Correction (where) | Verified locally |
|---|---|---|---|
| 1.1 Feedback leakage | The RPC filtered memories by `activity_date < before_date` only. Reviewed outcomes were attached whenever they existed, so feedback written *after* the evaluated day could shape a historical replay. | `match_behavioral_memory(..., p_feedback_cutoff)` (003) uses only feedback with `reviewed_at < cutoff`, where cutoff = `least(p_feedback_cutoff, start of p_before_date UTC)`. A caller cannot widen it, only narrow it. If an outcome is revised, the latest one before the cutoff wins. Timeline triggers in 001: an alert cannot be dated before its activity day, and feedback cannot be dated before its alert. Analysts cannot set `reviewed_at`: there is no column grant, so the DB default `now()` applies. | 6 replay cases + 3 timeline/backdating tests |
| 1.2 Cross-employee consistency | `detection_results.daily_feature_id` and `alerts.detection_id` were plain FKs, so a detection could point at another employee's day. | Composite FK `dr_daily_feature_same_employee_date (daily_feature_id, employee_id, activity_date)`, backed by the unique key `(id, employee_id, activity_date)` on daily features. Composite FK `alerts_detection_same_employee (detection_id, employee_id)`, backed by `dr_id_employee_uq`. `analyst_feedback` reaches the employee only through its alert, so it inherits the same guarantee. | 4 FK tests |
| 1.3 Version isolation | Baselines, detections and memories had no `feature_extraction_version`. Memory uniqueness ignored the summary template. A re-run under a new extraction version would have overwritten old rows. | `feature_extraction_version` added to baselines, detections and memory. Unique keys now contain every version that defines a row: daily `(employee, date, fx)`; baselines `(…, fx, baseline_version)`; detections `(employee, date, fx, model, threshold)`; memory `(employee, date, fx, embedding_model, summary_template)`. The RPC must be told all three memory versions. Python upsert keys (`UNIQUE_KEYS`) match. `BaselineService` refuses history that mixes versions. | 6 SQL + 4 Python tests |
| 1.4 Cross-employee access | Revision 1 had a `behavioral_memory` SELECT policy, so direct table reads could bypass the RPC's same-employee restriction. | No privileges and no policy on `behavioral_memory` for `authenticated`: retrieval is RPC-only. The RPC (SECURITY DEFINER) re-checks dataset access and the cross-employee grant, raising 42501. For `same_employee`, the employee must belong to the requested dataset. `aura_user_access` has the check `aua_cross_requires_senior`. Backend: `backend/core/access.py` (`AccessContext`) applies the same rules before any call made with the secret key. | 11 SQL + 2 Python tests |
| 1.5 Audit | Audit rows were written by the application after the operation, outside its transaction. Privileges were broad. | Triggers write audit rows **in the same transaction**: employees, daily features and baselines/memory per statement (with row counts); detections, alert insert/status change, feedback and `aura_user_access` per row (old/new for access changes). The actor comes from the JWT (`<role>:<sub>`). For service_role, the `x-aura-actor` header is recorded as `service_role:<actor>`. Append-only: no UPDATE, DELETE or TRUNCATE privilege for any API role, plus row and TRUNCATE triggers that also block the table owner. | 10 tests |
| 1.6 Least privilege | `grant all on all tables in schema public to service_role`. Default EXECUTE on functions for PUBLIC. | Revoke everything on the 9 tables from PUBLIC, anon, authenticated and service_role, then grant explicitly. service_role gets SELECT/INSERT/UPDATE on 7 tables, DELETE only on `employees` (erasure cascade) and `aura_user_access`, SELECT/INSERT on feedback and audit, and no TRUNCATE anywhere. EXECUTE is revoked from all roles on every AURA function, then granted per function. Every SECURITY DEFINER function has `search_path` pinned. RLS is on for all 9 tables, and no policy has an unconditional `true` condition. | 7 tests |

## 2. Local validation

`scripts/validate_migrations_local.py` runs against a throwaway PostgreSQL 17.5 cluster (port 55432, removed after the run). Results: `reports/migration_validation_local.json`.

| Group | Passed | Failed |
|---|---|---|
| Existing checks (rev 1 behaviour) | 55 | 0 |
| New checks for the rev 2 corrections | 56 | 0 |
| **Total** | **111** | **0** |

**What the local run did NOT validate.** It must not be read as pgvector validation:

- **pgvector itself.** The local server has no pgvector, so `vector(384)` was replaced by `real[]` with a SQL cosine function, and the `create extension vector` and HNSW index lines were skipped.
- **The Supabase API layer.** PostgREST request handling, real Supabase JWTs and `notify pgrst` were not exercised.
- **Supabase's roles.** The roles, `auth.uid()` and the default privileges are local stand-ins that imitate Supabase.

These items move to the live tests in `scripts/test_supabase.py`, which are blocked until the migrations are applied.

## 3. Roles

| Role | Can | Cannot |
|---|---|---|
| anon | nothing | read or write any AURA table; execute any AURA function |
| authenticated (no `aura_user_access` row) | call the helper functions | see any employee data (RLS returns 0 rows) |
| analyst | read its datasets' employees, features, baselines, detections and alerts; update `alerts.status`; insert feedback as itself; same-employee RPC retrieval | read `behavioral_memory` directly; use cross-employee scopes; set risk_score or reviewed_at; act as another analyst; read audit logs |
| senior_analyst (with `can_view_reviewed_incidents`) | as analyst, plus the `reviewed_incidents` and `historical_patterns` scopes within its datasets | use any dataset it was not granted |
| auditor | read `audit_logs` | read employee data; use semantic retrieval |
| admin | as senior analyst (if granted) and read audit logs | change or delete audit rows |
| service_role (backend secret key) | ingestion, analysis, alert creation, erasure via `employees` delete | UPDATE, DELETE or TRUNCATE audit rows; TRUNCATE any table; DELETE detections, alerts, feedback or memory directly |

**The secret key bypasses RLS.** Whenever the backend acts for a person, it must pass that person's `AccessContext` to the services. `BehavioralAnalysisService` and `SemanticMemory.find_similar` enforce it, and it is also what the backend sends as `x-aura-actor` for the audit trail. **The secret key must never reach a browser.** Front-end clients must use the publishable key together with a user session.

## 4. Remaining security limitations

- **The audit log is tamper-resistant, not tamper-proof.**
  - A superuser or the table owner (`postgres` in Supabase) can disable the triggers, drop the table or edit the WAL.
  - Supabase project administrators have that level of access.
  - True tamper evidence needs off-database export, for example hash-chained or WORM storage. Not implemented.
- **Backend authorisation depends on the code.** Calls made with the secret key are only as safe as the backend code that builds `AccessContext`. A bug there is not caught by RLS.
- **The actor header is trusted from service_role.** The `x-aura-actor` value is taken on trust from the backend. It is ignored for every other role, so analysts cannot spoof it.
- **Supabase's default grants can creep back.** Supabase may re-grant default privileges on objects created later. Any new migration must repeat the explicit revoke/grant pattern, and `aura_schema_report()` should be checked after each deploy.
- **Live JWT tests are blocked.** Tests with real users need test identities, which are not configured. Those policies are verified only with simulated JWT claims on local PostgreSQL.
