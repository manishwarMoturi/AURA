# AURA Database Schema (Supabase / PostgreSQL)

Migrations: `backend/database/migrations/`
| File | Purpose |
|---|---|
| `001_initial_schema.sql` | Core tables, version-aware unique keys, composite cross-employee FKs, timeline triggers, append-only audit log with transactional audit triggers |
| `002_vector_memory.sql` | `pgvector` extension (schema `extensions`), `behavioral_memory` (vector(384), HNSW cosine index, keyed by extraction/embedding/template versions) |
| `003_security_policies.sql` | `aura_user_access`, helper functions, `match_behavioral_memory()` (SECURITY DEFINER, feedback cutoff), `aura_storage_usage()`, `aura_schema_report()`, RLS on all 9 tables, explicit least-privilege grants |

**Revision 2 (2026-12-15):** corrected in place because the files had never been deployed. Every change is listed in `reports/migration_security_review.md`.

**Applying them:** the Supabase secret key goes through PostgREST, which cannot run DDL, and `.env` has no database connection string. Paste the three files **in order** into the Supabase Dashboard → SQL Editor. All three can safely be re-applied; this was checked on PostgreSQL 17.

## Validation status

| Check | Result |
|---|---|
| Real PostgreSQL 17.5, throwaway cluster (`scripts/validate_migrations_local.py`) | **111/111 assertions passed** (55 existing + 56 new): apply, re-apply, constraints, composite FKs, version coexistence, feedback cutoff, audit triggers, privileges, RLS per role |
| Not validated locally | `create extension vector`, HNSW index (pgvector isn't installed locally; the test swaps `vector(384)` for `real[]` with a SQL cosine operator). These lines are checked only when applied on Supabase. |
| Live Supabase | Connection and auth verified. **Schema not yet applied**, so the live round-trip tests are reported as *blocked* (see `reports/test_results_supabase.json`). |

## Tables

### `employees`
| Column | Type | Notes |
|---|---|---|
| id | uuid PK | `gen_random_uuid()` |
| source_dataset | text NOT NULL | e.g. `cert_r4.2`; format check `^[a-z0-9][a-z0-9_.-]{1,63}$` |
| source_user_id | text NOT NULL | e.g. `BTL0226` |
| department, role, business_unit, functional_unit, team | text | from the LDAP snapshot only |
| directory_snapshot | text | e.g. `LDAP/2010-08.csv` |
| is_active, created_at, updated_at | | `updated_at` maintained by trigger |

**`UNIQUE (source_dataset, source_user_id)`** namespaces identities, so r4.2 `AAM0658` and r5.2 `AAM0658` are different employees. No names, e-mail addresses or supervisors are stored.

### `daily_activity_features`
- `employee_id` FK (cascade) and `activity_date`.
- The 15 model features: integer, `CHECK >= 0`, **nullable**. NULL means the stream was *not ingested*; 0 means the stream was observed and nothing happened.
- `day_of_week` is 0–6. `is_weekend` must be 0 or 1 and agree with `day_of_week`.
- Consistency checks: after-hours logons ≤ logons, after-hours USB ≤ USB connects, after-hours web ≤ web visits.
- `email_evidence` and `file_evidence` (jsonb, NULL when the stream wasn't ingested) are kept out of the 15-feature model.
- `data_completeness` (jsonb per stream), `completeness_status` (`complete|partial|missing`) and `activity_present`.
- `feature_extraction_version` and `supporting_event_refs`: original CERT event IDs, at most 20 per stream per day.
- **`UNIQUE (employee_id, activity_date, feature_extraction_version)`** is the idempotent upsert key. Index on `(employee_id, activity_date desc)`.

### `behavioral_baselines`
- `baseline_date` is the evaluated day. `window_days ∈ {7,14,30,90}`. `day_scope ∈ {all, weekday, weekend}`.
- `history_start`, `history_end`, `n_observations`, `min_required` and `status ∈ {ok, insufficient_history}`.
- `feature_means`, `feature_stds`, `feature_medians`, `feature_mads` (scaled MAD) and `robust_stats` (per metric: status, n, p90, max, zero fraction, trend slope/direction, missing-stream days).
- **`CHECK (history_end < baseline_date)`**: a baseline can never include its own day or later days.
- `CHECK (history_start >= baseline_date - window_days)`.
- `CHECK`: when status isn't `ok`, the statistic columns must be NULL (no fabricated statistics).
- `CHECK (n_observations <= window_days)`. A "90-day" baseline built from 60 days of data records its real observation count.
- `feature_extraction_version` NOT NULL. `UNIQUE (employee_id, baseline_date, window_days, day_scope, feature_extraction_version, baseline_version)`: baselines of different extraction versions never mix or overwrite each other.

### `behavioral_memory` (002)
- `summary` (1–2000 chars, PII-minimised template), `embedding extensions.vector(384)`, `evidence_refs`, `feature_extraction_version`, `embedding_model_version`, `summary_template_version`.
- `UNIQUE (employee_id, activity_date, feature_extraction_version, embedding_model_version, summary_template_version)`. HNSW index with `vector_cosine_ops`.
- **No table privileges and no RLS policy for `authenticated`**: memory is reachable only through the RPC.
- `match_behavioral_memory(p_query_embedding, p_source_dataset, p_before_date, p_embedding_model_version, p_summary_template_version, p_feature_extraction_version, p_scope, p_employee_id, p_match_count, p_feedback_cutoff)` (in 003):
  - Always filtered by source dataset, **`activity_date < p_before_date`** and all three versions.
  - Analyst outcomes are attached only when `reviewed_at < least(p_feedback_cutoff, start of p_before_date UTC)`; the latest one before the cutoff wins.
  - Scopes: `same_employee` (the employee must belong to the dataset); `reviewed_incidents`; `historical_patterns`.
  - `SECURITY DEFINER` with a fixed `search_path`. It checks dataset access and, for cross-employee scopes, `aura_can_view_cross_employee()`, raising 42501 otherwise. `k` is capped at 50.

### `detection_results`
- `xgboost_score` (0–1 or NULL), `classification ∈ {normal, suspicious, not_scored}`, `threshold_value`, `isolation_forest_score` (experimental), `shap_explanations`, `behavioral_deviations` (UEBA), `model_version`, `threshold_version`, `baseline_version`, `data_quality_warnings`.
- `CHECK`: the score and the threshold are present exactly when the day was scored.
- `feature_extraction_version` NOT NULL. `UNIQUE (employee_id, activity_date, feature_extraction_version, model_version, threshold_version)`.
- **Composite FK** `(daily_feature_id, employee_id, activity_date)` → `daily_activity_features (id, employee_id, activity_date)`, so a detection can only reference its own employee's record for the same day.

### `alerts`
- `status ∈ {open, under_review, closed_benign, closed_policy_violation, escalated, dismissed}`, `alert_source`, `supporting_evidence`.
- **`risk_score numeric(5,2) NULL`**, with `CHECK 0–100`. It stays NULL until a risk engine exists.
- `UNIQUE (detection_id)`: one review item per detection. `updated_at` trigger.
- **Composite FK** `(detection_id, employee_id)` → `detection_results (id, employee_id)`: an alert cannot reference another employee's detection.
- Timeline trigger: `created_at` cannot precede the activity day. The backend creates alerts insert-if-absent, so re-ingestion never resets an analyst's status.

### `analyst_feedback`
- `alert_id` FK, `analyst_id`, `review_outcome ∈ {true_positive, false_positive, benign_explained, needs_more_information}`, `review_notes` (≤ 4000 chars), `reviewed_at`.
- `reviewed_at` is the moment the outcome became available. Analysts cannot set it (no column grant). A trigger rejects feedback dated before its alert.

### `audit_logs`
- `actor`, `action`, `resource_type`, `resource_id`, `details`, `created_at`.
- **Append-only**: no API role has UPDATE, DELETE or TRUNCATE. Row and TRUNCATE triggers also block the table owner. A superuser can still disable triggers, so the log is tamper-*resistant*, not tamper-proof.
- **Written by triggers in the same transaction as the change**: statement-level (with row counts) for employees, daily features, baselines and memory; row-level for detections, alert inserts and status changes, feedback and access-permission changes.
- Actor: `<jwt role>:<sub>`. For service_role, the backend's `x-aura-actor` header gives `service_role:<actor>`.

### `aura_user_access` (003)
- `user_id` (= `auth.uid()`), `app_role ∈ {analyst, senior_analyst, auditor, admin}`, `allowed_source_datasets text[]`, `can_view_reviewed_incidents`.

## Security model (003)

| Role | Access |
|---|---|
| `anon` (publishable key) | **None.** All table privileges are revoked and there are no policies. EXECUTE on the AURA functions is revoked. |
| `authenticated` | Allowed only when listed in `aura_user_access`, and only for the listed source datasets. SELECT on the data tables. UPDATE of **only** `alerts.status`. INSERT of own `analyst_feedback` (`analyst_id = auth.uid()`). `audit_logs` is readable only by auditor/admin. `aura_user_access` itself isn't readable. |
| `service_role` (secret key, backend only) | Bypasses RLS by design, but holds **explicit** grants only: SELECT/INSERT/UPDATE on 7 tables; DELETE only on `employees` (erasure cascade) and `aura_user_access`; SELECT/INSERT on feedback and audit logs; no TRUNCATE. EXECUTE on `aura_storage_usage()` and `aura_schema_report()`. |

- No policy uses `USING (true)`. This is verified by a test that queries `pg_policies`.
- Every SECURITY DEFINER function has a fixed `search_path`. EXECUTE is revoked from everyone, then granted per function.
- Because the secret key bypasses RLS, backend calls made for a person enforce `backend/core/access.py` (`AccessContext`), which mirrors the SQL helpers.

## What is deliberately *not* stored

- The raw CERT logs. Only per-day aggregates and capped event-ID references are stored.
- E-mail bodies, file contents, URLs, file names, e-mail addresses, recipient domains and personal names.
- Ground-truth insider labels. These stay in `data/processed/ueba_subset/ground_truth_eval_only.parquet`, which only the offline evaluation uses.
