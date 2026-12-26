# AURA: Supabase integration, persistent memory and personalised UEBA (status 2026-12-16, live)

## Status at a glance

| Item | Status |
|---|---|
| SQL security corrections (Tasks 1.1–1.6) | **Done.** See `migration_security_review.md`. |
| Local PostgreSQL 17.5 validation | **111/111 passed** for 001–003 (plus 48/48 for migration 004 of the risk phase). pgvector is validated **live**, not locally. |
| Live Supabase migrations 001–003 | **Applied by the project owner and verified live**: 9 tables with RLS, pgvector 0.8.2, `extensions.vector(384)`, HNSW cosine index, 15 functions, no anon grants. |
| CERT subset in Supabase | **Loaded twice; idempotent** (table below). |
| Live tests | **18 live tests passed**; **11 identity-based tests BLOCKED/DEFERRED** by project decision (no Supabase test accounts). They are not counted as passed. |
| `test_supabase.py` totals | **47 pass / 0 fail / 11 blocked** |
| Migration 004 (adaptive risk scoring) | **Applied by the project owner and verified live** (2 tables with RLS, alert risk columns, constraints, triggers). |
| Risk assessments in Supabase | **671 stored, idempotent on a second pass; 24 alerts carry traceable risk scores (21 XGBoost + 3 risk_engine review alerts); 5/5 live risk tests pass.** See below. |
| Migration 005 (agent intelligence, Phase 7a) | **Deployed live 2026-12-16**; locally validated 56/56; live tests 4/4 pass. `agent_results` holds 3,355 rows (4 agents + 1 consensus × 671 assessments), idempotent on re-run; `agent_narratives` 0; `llm_invocations` 1 metadata-only selftest row. Assessments, alerts and review statuses unchanged. |

## Live Supabase results (2026-12-16)

**Ingestion, `seed_supabase.py --backend supabase --repeat 2`** (starting from an empty project; 16 selftest audit rows were already there):

| After | employees | daily | baselines | memory | detections | alerts | audit |
|---|---|---|---|---|---|---|---|
| before | 0 | 0 | 0 | 0 | 0 | 0 | 16 |
| run 1 | 16 | 960 | 6,720 | 960 | 671 | 21 | 727 |
| run 2 | 16 | 960 | 6,720 | 960 | 671 | 21 (0 new) | 730 |

The counts match the local run exactly. Run 2 wrote no new data rows; its 3 audit rows record the re-upserts. Run time was 1,473 s for pass 1 and 1,332 s for pass 2; most of it is network round trips during analysis, about 1.7 s per employee-day.

**pgvector:** database cosine vs local NumPy cosine max |diff| = 5.96e-08, with identical ranking. The RPC filters (dataset, version, template, date, feedback cutoff) were all confirmed live.

**Security (service-role and anon checks run live):** composite FKs reject cross-employee links, an alert at `under_review` stays there after re-ingestion, and future feedback is invisible to historical replay. Audit UPDATE and DELETE fail with PermissionDenied. The anon key is denied on all tables and RPCs.

**Storage** (`aura_storage_usage()`, real Postgres sizes): **45.2 MB total**. That is baselines 32.3 MB, memory 6.8 MB, daily 3.4 MB, detections 2.1 MB, audit 0.5 MB, and alerts, feedback and employees together under 0.3 MB.

**Latency** (`benchmark_supabase.py`, from this laptop, median of 15):

| Operation | Median | p90 |
|---|---|---|
| get_employee | 221 ms | 282 ms |
| 90-day history | 354 ms | 369 ms |
| baselines (7 rows) | 192 ms | 211 ms |
| match_behavioral_memory k=5 / k=10 | 187 ms | 198 ms |
| get_alerts | 184 ms | 196 ms |
| aura_storage_usage() | 185 ms | 193 ms |
| **Integrated analysis (persist=False), 20 days** | **1,331 ms** | 1,643 ms |

Locally the same analysis takes 179 ms. The live time is dominated by about 6 sequential PostgREST round trips at ~180 ms each.

**Adaptive risk scoring, live (migration 004; `seed_risk_assessments.py --backend supabase`):**

| After | risk_scoring_config | risk_assessments | alerts | audit |
|---|---|---|---|---|
| before 004 data | 0 | 0 | 21 | 730 |
| pass 1 | 1 | 671 | 24 (3 `risk_engine` review alerts) | 1,461 |
| pass 2 (idempotency) | 1 | 671 (0 created) | 24 (0 new, 0 status changes) | 1,461 |

Bands: low 542, medium 38, high 10, critical 3, 78 incomplete days with no band; no incomplete day is shown as low. Stored configuration hash = frozen `47cb176e7c66…`. Storage after 004: **48.5 MB** (`risk_assessments` 2.9 MB). 1,898 ms per live assessment, dominated by the analysis re-run over the network. Details: `adaptive_risk_scoring_report.md`, *Final live integration*.

**Deferred (BLOCKED, not passed):** the 11 live authorization tests that sign in as analyst, senior analyst, auditor and outsider. These policies are only covered by simulated JWT claims on local PostgreSQL. Account setup steps are in `supabase_test_accounts.md`.

## What changed in revision 2

### Schema and migrations
- **Feedback leakage.**
  - Retrieval uses analyst outcomes only if `reviewed_at` is before the cutoff. The cutoff is at most the start (UTC) of the evaluated day.
  - Alert and feedback timestamps cannot precede what they refer to.
  - Analysts cannot backdate feedback.
- **Cross-employee consistency.** Composite FKs make a detection point at its own employee's record for the same day, and an alert at its own employee's detection.
- **Version isolation.**
  - `feature_extraction_version` is on every derived table and in its unique key.
  - Memory is also keyed by embedding-model and summary-template versions.
  - A new version adds rows instead of overwriting existing ones.

### Access control and audit
- **Memory access.**
  - `behavioral_memory` cannot be read directly: it is reachable only through the SECURITY DEFINER RPC.
  - The RPC checks dataset access and cross-employee permission.
  - The backend's `AccessContext` applies the same rules, because the secret key bypasses RLS.
- **Audit.**
  - Triggers write the audit rows in the same transaction as the change.
  - The log is append-only for every API role, and triggers also block the table owner.
  - Access-permission changes are audited with their old and new values.
- **Least privilege.**
  - Explicit grants replace the schema-wide `grant all`.
  - No TRUNCATE anywhere, and EXECUTE is granted per function.
  - Every SECURITY DEFINER function has a pinned `search_path`.

### Python layer
- Upsert keys match the new unique keys.
- Alerts are insert-if-absent, so re-ingestion keeps the analyst's status.
- The `x-aura-actor` header feeds the audit trail.
- `SQLSTATE 42501` maps to `PermissionDenied`.
- Analysis output adds the threshold version, a feature-compatibility block and the feedback cutoff used.

## Data (local backend; the same subset is ready for Supabase)

| | Count |
|---|---|
| Employees | 16 (4 CERT insiders: scenarios 1, 1, 2, 3; 12 normal users) |
| Daily activity records | 960 (60 days each; 671 with activity) |
| Behavioral baselines | 6,720 (5,280 `ok`, 1,440 `insufficient_history` with no statistics stored) |
| Embeddings | 960 (384-d, unit norm) |
| Detection results | 671 |
| Review alerts | 21 (XGBoost ≥ 0.9271, all `open`, `risk_score` NULL) |
| Audit entries | 698 |

**Idempotency** (`seed_supabase.py --backend local --repeat 2`, from an empty repository):

| After | employees | daily | baselines | memory | detections | alerts | audit |
|---|---|---|---|---|---|---|---|
| run 1 | 16 | 960 | 6,720 | 960 | 671 | 21 | 696 |
| run 2 | 16 | 960 | 6,720 | 960 | 671 | 21 (0 new) | 698 |

The 2 extra audit rows record the re-upsert as an update of employees and of daily features. Unit tests also confirm that re-ingestion keeps an alert at `under_review` and keeps its feedback.

## Examples (CERT r4.2 records; full output in `test_results_ueba.json`)

**Normal day: JCR0921, 2010-08-12.**
- XGBoost: 0.019 → `normal` (threshold 0.9271, `xgb_fpr_1pct_validation_v1`). Experimental Isolation Forest: 0.339.
- UEBA: 12 metrics scored, 0 notable, max |z| 0.67.
- Most similar earlier days: 08-10 (1.00), 08-04 (0.97). Feedback cutoff 2010-08-12T00:00Z.

**Unusual day: BDV0168, 2010-07-30** (a scenario-1 insider day; the label is used only offline).
- XGBoost: 0.043 → `normal`. Experimental Isolation Forest: 0.699.
- SHAP top contributors: `http_visits` (−3.34), `http_leak_sites` (+3.03).
- UEBA: 5 notable increases against 22 prior weekdays:
  - logons 3 vs typical 1;
  - 1 after-hours logon (previously always 0);
  - 6 USB connections, all after hours (previously always 0);
  - 15 files copied to removable media (previously 0).

This day shows why the signals are kept separate: the supervised model misses it while the personal baseline flags it. That is a deviation for human review, not proof of wrongdoing.

**Semantic retrieval.**
- An "after-hours USB + removable-media copies" query returned USB-heavy days (`semantic_memory_report.md`).
- Replay test outcomes, given a review of false_positive followed by a revision to true_positive:
  - On the day of the first review: nothing visible.
  - The next day: `false_positive`.
  - After the revision: `true_positive`.
  - A future cutoff is clamped back to the evaluated day.

**Cold start.** On each employee's first ingested day there are 0 scored UEBA metrics and 12 with insufficient history. The output carries an explicit cold-start warning and stores no statistics. 16/16 employees have a usable 30-day baseline after 20 days.

**Missing streams.** A real day with web and email not ingested comes back `not_scored` (nothing imputed), and its metrics are marked *missing*, not zero.

## Performance (CPU, 16 GB)

| Measure | Value |
|---|---|
| MiniLM load | 0.9–1.3 s (once per process) |
| Embedding | ~107 summaries/s |
| Similarity search (embed + search, local) | 26 ms/query |
| Integrated analysis (model + baselines + UEBA + retrieval) | 179 ms/day |
| Seed pass 1 / pass 2 | 323 s / 285 s (baselines 80 s, analysis 196 s) |
| Peak memory (seed) | 791 MB; test suites 165–378 MB |
| Storage (local payload estimate) | 42.5 MB, of which baselines 35.8 MB. The real Postgres size (`aura_storage_usage()`) is blocked until the migrations are applied. |

## Remaining blockers
1. **11 live identity tests are deferred** until the four Supabase Auth test accounts exist (`supabase_test_accounts.md`).
2. **Migration 004 (risk scoring)** is written and validated locally, but not yet deployed (see `adaptive_risk_scoring_report.md`).

## Security limitations
- **The audit log is tamper-resistant, not tamper-proof.** The table owner, a superuser or a Supabase admin can disable the triggers.
- **The backend's authorisation is only as good as its code.** The secret key bypasses RLS, so each call made for a user depends on the code building the right `AccessContext`.
- **Default privileges could return.** Supabase may re-grant default privileges on new objects, so every future migration must repeat the explicit revoke/grant pattern.

## Model limitations (unchanged)
- `http_after_hours` (73.1%), `http_job_sites` (60.8%) and `http_cloud_storage` (85.4%) are imperfectly mapped. Their exact-match rates are flagged on every analysis.
- The original training-time feature definitions are unavailable.
- Raw CERT r4.2 shares provenance with the training data, so these results are not independent external validation.
- XGBoost scores are not calibrated probabilities of malicious intent. Isolation Forest remains experimental.
- UEBA deviations and semantic similarity are not proof of wrongdoing. No score is combined, and no employment decision is made.

## Recommended next phase
The adaptive risk scoring phase has started; see `adaptive_risk_scoring_report.md`. Before production use:
- create the test identities and run the deferred live RLS tests;
- decide how long baselines are kept, since they are about 70% of the 45 MB live footprint.
