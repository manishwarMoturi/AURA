# AURA Phase 8: live integration report

**Date:** 2026-12-16. **Database:** the project's Supabase instance (credentials read from `.env`, never
printed). **Status:** migration 006 verified live; the six approved investigations are persisted
in both modes; a second run was idempotent; existing results are unchanged. Live checks: **27 passed,
0 failed, 0 blocked, 1 deferred** (the 11 identity-based tests, recorded as one entry).

External LLM requests: **0**. The Groq smoke test was not run. No model, threshold or `risk_v1.0` setting
changed.

## 1. Migration 006 verification

| Check | Result |
|---|---|
| All 17 AURA tables reachable through PostgREST | PASS (PostgREST recognises the 006 schema) |
| RLS enabled on `investigation_timelines`, `attack_mappings`, `security_recommendations` | PASS |
| Composite FKs and consistency constraints (`it_employee_dataset`, `it_assessment_consistent`, `it_alert_same_employee`, `it_window_contains_day`) | PASS |
| `am_post_assessment_phase` (post-assessment mapping must be `phase='after'`) | PASS: present live |
| anon grants on the 006 tables | PASS: 0 |
| anon (publishable key) reads of 006, `risk_assessments`, `agent_results`, `alerts` | PASS: no rows returned |
| service_role privileges on the 006 tables | PASS: SELECT and INSERT only (no UPDATE, DELETE or TRUNCATE) |
| Immutability, no-truncate and audit triggers | PASS: 9 triggers present |
| Migrations 001–005 unchanged | PASS: file hashes match the manifest (001 `c1ae1048`, 002 `518ab94f`, 003 `69a1b455`, 004 `c7eebfd4`, 005 `5111f5db`) |

**`am_post_assessment_phase` and migration 007.** At my first live check this constraint was missing
from the deployed 006. I therefore wrote a corrective migration,
`backend/database/migrations/007_post_assessment_phase.sql` (SHA-256 `9a996a62…734e0500`), instead
of editing the deployed 006. By the time the live checks ran, the constraint was present. 007 only adds
the constraint if it is absent, so running it again is harmless. It passes 7 local checks (simulate
the deployed 006 without the constraint, apply, re-apply, definition). The local validator now passes
**295/295**.

## 2. Persisted investigations

Only the six approved cases were persisted. Each was persisted in both modes, giving 12 timelines.
Timelines for the other 665 assessed days remain on demand. Raw CERT logs and the Parquet index stay
local; only the validated, bounded timeline rows (local `stream:event_id` references, no URLs,
addresses, file names or hostnames) were sent.

Versions: `timeline_builder_v1.1`, `sequence_rules_v1.1`, `attack_mapping_table_v1.1`, `nist_kb_v1.0`
(rules `nist_recommendation_rules_v1.0`), `framework_grounding_v1.2`. Every timeline links to its
`risk_v1.0` assessment. Where an alert exists for that day, the timeline links to it.

| Case | Mode | Items | Patterns | Mappings stored (non-`no_mapping` in bold) | NIST rows | Linked alert |
|---|---|---|---|---|---|---|
| JCR0921 2010-08-12 normal day | detection | 93 | 0 | 2 × no_mapping | 4 | none |
| | retrospective | 117 | 0 | 2 × no_mapping | 4 | |
| RJB0088 2010-08-02 cold start | detection | 43 | 0 | none | 2 | none |
| | retrospective | 106 | 0 | 1 × no_mapping | 4 | |
| BDV0168 2010-07-30 | detection | 129 | 7 | **T1052.001 candidate (moderate, assessed day)**; 3 × no_mapping | 22 | none |
| | retrospective | 157 | 7 | same | 22 | |
| BTL0226 2010-10-08 (XGBoost missed) | detection | 105 | 6 | **T1052.001 candidate (moderate, assessed day)**; 4 × no_mapping | 22 | risk_engine review alert |
| | retrospective | 127 | 6 | same | 22 | |
| CCL0068 2010-11-29 (critical false positive) | detection | 20 | 0 | 1 × no_mapping | 18 | risk_engine review alert |
| | retrospective | 88 | 2 | **T1052.001 candidate (limited, phase after)**; **T1048 context only (weak, phase after)**; 1 × no_mapping | 27 | |
| BDV0168 2010-08-10 (XGBoost flag, no agent finding) | detection | 57 | 1 | 3 × no_mapping | 20 | xgboost_threshold alert |
| | retrospective | 132 | 1 | same | 20 | |

Totals: **12 timelines, 33 mapping rows, 187 recommendation rows.** The same recommendation and outcome
ID can appear twice for one timeline, once under NIST CSF 2.0 and once under SP 800-61 Rev. 3. SP
800-61r3 is organised by CSF outcomes, so these are distinct rows under the 006 unique key, not
duplicates.

CCL0068: the detection-time view stores no exfiltration candidate. The retrospective view's two
mappings rest only on activity after the assessed day, so both are stored as `phase='after'`
post-assessment context and cannot change the original assessment.

## 3. Idempotency and temporal integrity

| Check | Result |
|---|---|
| Run 2 (and a later full re-execution) created 0 rows | PASS: every 006 row byte-identical, including `created_at` |
| Duplicates on the exact 006 UNIQUE keys | PASS: 0 timelines, 0 mappings, 0 recommendations |
| Detection-time and retrospective timelines have distinct ids and keys for every case | PASS |
| No post-assessment item, pattern or mapping in any detection-time timeline; window ends on the assessed day | PASS (read back from the database) |
| Every post-assessment mapping stored with `phase='after'` | PASS |
| Mappings resting on ambiguous USB pairing never above `limited` | PASS |
| CCL0068 detection-time: no exfiltration candidate from email volume alone | PASS |

## 4. Immutability, constraints and audit

| Check | Result |
|---|---|
| UPDATE / DELETE of a persisted timeline as service_role | PASS: refused |
| UPDATE of a mapping; DELETE of a recommendation | PASS: refused |
| Timeline linked to another employee's risk assessment (raw insert, bypassing the app validator) | PASS: rejected by `it_assessment_consistent` |
| Post-assessment mapping labelled `assessed_day` (raw insert) | PASS: rejected by `am_post_assessment_phase` |
| Audit entries for the three 006 tables | PASS: 12 + 11 + 12 = 35 statement-level entries (11 of the 12 timelines have mapping rows) |
| Refused writes left the 006 rows unchanged and added no audit rows | PASS |

## 5. Invariance of existing records

Read-only comparison against the end of Phase 7a (`scripts/live_invariance_check.py` →
`live_invariance_phase8.json`, `all_unchanged: true`) and before/after snapshots in this run:

* 671 risk assessments: content fingerprint unchanged.
* 24 alerts: fingerprint unchanged, all 24 still `open`.
* 3,355 agent and consensus rows: counts and content fingerprint unchanged.
* Employees 16, daily features 960, baselines 6,720, behavioral memory 960, detections 671: unchanged.
* Model files and the frozen `risk_v1.0` configuration: protected-file hashes unchanged
  (`test_timeline_persistence.py`). XGBoost threshold 0.9271 unchanged.
* Row-count changes: only `investigation_timelines` (0→12), `attack_mappings` (0→33),
  `security_recommendations` (0→187) and `audit_logs` (1,494→1,529, all 35 attributable to the 006
  tables). The single `llm_invocations` row is the documented Phase 7a self-test row.

## 6. Live table counts (after)

| Table | Rows | Table | Rows |
|---|---|---|---|
| employees | 16 | risk_scoring_config | 1 |
| daily_activity_features | 960 | risk_assessments | 671 |
| behavioral_baselines | 6,720 | agent_results | 3,355 |
| behavioral_memory | 960 | agent_narratives | 0 |
| detection_results | 671 | llm_invocations | 1 |
| alerts | 24 | investigation_timelines | 12 |
| analyst_feedback | 0 | attack_mappings | 33 |
| audit_logs | 1,529 | security_recommendations | 187 |
| aura_user_access | 0 | | |

## 7. Storage and latency

Storage (`pg_total_relation_size` via `aura_storage_usage()`): **58.5 MB in total** (55.8 MiB). Of
that, investigation_timelines is 0.52 MB, security_recommendations 0.36 MB and attack_mappings 0.14 MB.
Behavioral baselines remain the largest table (32.3 MB). Persisting all 671 days in both modes would
add roughly 60 MB, extrapolated from 12 timelines (about 43 KB each with indexes, plus children). This
is one reason timelines stay on demand.

| Operation (laptop → Supabase) | n | Median | p95 | Max |
|---|---|---|---|---|
| Build investigation locally (timeline + mapping + recommendations) | 12 | 349 ms | 402 ms | 457 ms |
| Persist bundle, first insert (timeline + mappings + recommendations, 3–5 round trips) | 12 | 949 ms | 1,026 ms | 1,119 ms |
| Persist bundle, idempotent re-run | 12 | 1,030 ms | 1,100 ms | 1,154 ms |
| Read back one investigation (3 queries) | 12 | 615 ms | 819 ms | 859 ms |

Peak RSS 832 MB; full script (checks + 2 runs + verification) 124 s. Persistence latency is mostly
network round trips. The local build stays within the 2 s / 1.5 GB targets.

## 8. Tests

| Suite | Pass | Fail | Blocked | Deferred |
|---|---|---|---|---|
| Live checks (`persist_investigations_live.py` → `phase8_live_test_results.json`) | 27 | 0 | 0 | 1 |
| `test_timeline_persistence.py --live` (the 4 formerly blocked live groups now executed) | 12 | 0 | 0 | 1 |
| Local migration validator (001–007) | 295 | 0 | – | – |

The first execution of the live script reported 3 failures. All three were defects in the test code,
not the database, and were fixed before the final run:
1. The duplicate count used a narrower key than the 006 UNIQUE key, so the CSF / SP 800-61 pairs were
   miscounted as duplicates.
2. The cross-employee probe used a timeline key that failed the 64-hex format check, so it was rejected
   for the wrong reason.
3. The post-phase probe had no supporting pattern, so `am_mapping_needs_pattern` rejected it first.

The final probes require the rejection to name the intended constraint. The first run's output is kept
in `phase8_live_test_results_attempt1.json` and `phase8_live_run_attempt1.log`.

**Deferred:** the 11 identity-based authorization tests (analyst, senior analyst, auditor and outsider
sessions; dataset-scoped RLS as real users). There are no Supabase Auth test accounts. Dataset isolation
is verified structurally (composite FK to `employees(id, source_dataset)`, RLS policies present) and
locally with simulated sessions, but not as live users.

## 9. Limitations

* Live RLS behaviour for real analyst sessions is untested (deferred).
* The service-role key bypasses RLS; the backend must enforce `AccessContext` (Phase 9 design).
* Audit logs make changes detectable to non-owners; they are not tamper-proof against database owners.
* All earlier model limitations remain: shared provenance with the training data, three imperfect
  HTTP features, uncalibrated scores, experimental Isolation Forest, no reviewed incidents.
* ATT&CK candidates are behavioural context, not findings that a technique was used.
