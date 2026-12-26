# Migration 009 (Revision 3): local validation report

**Status: NOT DEPLOYED. Awaiting your approval.** Nothing in this round touched Supabase.

| Item | Value |
|---|---|
| File | `backend/database/migrations/proposed/009_human_centered_feedback.sql` (2,352 lines) |
| SHA-256 | `cefe66b7be36c2d884a51280015db656e80eb8b6d82fc09657ccdf508650938e` |
| Rollback | `backend/database/migrations/proposed/009_rollback.sql` |
| Rollback SHA-256 | `9b0a34a0e2d28757027b124649680370c212da1773f24a9ad14da8f60fdb65d4` |
| Line endings | CRLF, like 001–008. The hash covers the bytes on disk. |
| Local engine | PostgreSQL 17, a throwaway cluster created with initdb and removed after the run |
| Result | **534 / 534 passed.** Group 009: 191 / 191. Clean database: 14 / 14. All earlier groups: 329 / 329. |
| Command | `venv/Scripts/python.exe scripts/validate_migrations_local.py` (009 group: `scripts/validate_009.py`) |
| Raw results | `reports/migration_validation_local.json`, `reports/phase9b_test_results.json` |

## 1. Exact file, no harness rewriting

- **009 runs byte-for-byte as on disk.** The harness applies no text substitution to 009 or to its rollback.
- **009 names no pgvector type.** `match_reviewed_incidents` now takes the id of the investigated day's stored memory instead of a client vector. The legacy 003 function is redefined using its signature as read from the catalog.
- **What is still substituted.** Only 002 and 003 keep the long-standing local stand-in, because pgvector is not installed on this machine. `extensions.vector(384)` becomes `real[]`, with a SQL cosine operator, and the extension and HNSW lines are skipped.
- **Consequence for 009.** The `<=>` distance inside 009 functions ran against that stand-in column. Real pgvector and HNSW behaviour for 009 can only be confirmed after deployment.
- **Identities are local stand-ins.** The harness uses `set role authenticated` plus `request.jwt.claim.*`, the same mechanism PostgREST uses. These are **not** real Supabase Auth users.

## 2. Revision 2 → 3 corrections and the tests that cover them

| Your requirement | What changed | Tests (examples) |
|---|---|---|
| §1 CHECK with a subquery | `rcc_config_valid` now calls the immutable `aura_config_valid()`. It checks exact keys, value types, known sources, weight and cutoff in [0,1], required/optional split equal to the `required` flags, bands `0 < medium < high < critical ≤ 100`, accumulated bands, half-life in (0,365] and equal in both places, gain/floor/gap ranges, normalization sha256, UEBA weights and coverage. | The real `risk_v1.0` content is valid. 8 invalid variants are refused. A catalog query confirms no CHECK in the schema contains a subquery. |
| §1 Exact file on 001–008 | See section 1. | Applied to the representative database (001–008 plus data from the earlier groups) and to a clean 001–008 database. |
| §2 Eligibility | Added `aura_employee_day_label_at`. It gives one sample per employee-day across all alerts and detection versions. Statuses: `eligible`, `conflict`, `outstanding_review`, `partially_reviewed`, `needs_more_information`, `no_effective_decision`, `no_alert`. | 511 (employee-day × cutoff) evaluations matched the Python mirror exactly, covering all 7 statuses. Also tested: the cutoff boundary, later corrections not leaking backwards, and reopening suspending a label. |
| §2 Legacy bypass | 003 `match_behavioral_memory` read `analyst_feedback` directly. Its body is replaced; signature and grants are unchanged. | Pre-009 feedback rows are no longer visible. Only eligible employee-days are returned. Rollback restores the original body exactly (md5 equal). |
| §3 Evidence integrity | Every referenced row carries a content digest. The snapshot always binds the alert's detection and assessment (versions and digest). Consequential decisions need ≥ 2 references, ≥ 1 detection-time, and ≥ 1 assessment, detection or daily-feature record. `aura_void_stale_decision` is the recovery path. | A re-ingested daily feature makes confirmation and resolution return AU412. A stale pending or disputed decision can be voided; the disagreement becomes `voided` and both opinions are kept. A decision that is not stale cannot be voided. |
| §4 Publication freeze | Trigger `trg_rsc_frozen` refuses **every** insert into `risk_scoring_config`. Table-level INSERT is also revoked from authenticated and service_role. | Admin, service role and table owner are all refused. So is publishing a candidate's content under its own name. The configuration count is unchanged. |
| §5 Effective privileges | Table-level `REVOKE UPDATE ON alerts`; `INSERT ON analyst_feedback` revoked from authenticated **and** service_role. New feedback rows must reference a decision (`af_decision_required`, NOT VALID, so pre-009 rows are kept). | `has_any_column_privilege` is false for every case. A rolled-back proof shows this check does see table-level grants. Direct PostgREST-style status updates and legacy feedback inserts are refused. Helpers are not executable. Cross-dataset access, revoked idempotent replay and auditor writes are refused. |
| §6 Migration safety | The file is one transaction. | A planted conflicting object made 009 fail part-way: nothing remained and the privilege snapshot was identical. Safe rerun passed. Rollback reproduced the pre-009 snapshot exactly (grants, column grants, function privileges, policies, triggers, constraints, columns, function bodies). Re-apply passed. Clean database passed. |

## 3. Security regression coverage (group 009)

Each row lists the scenarios tested. All passed.

| Area | Scenarios tested |
|---|---|
| Identity | Missing claims; forged `service_role` claim; malformed `request.jwt.claims`; NULL application role; auditor; anon; service role (no EXECUTE on the RPCs); analyst from another dataset |
| Workflow | Missing ETag (AU428); stale ETag (AU412); reason code that does not fit the outcome; rationale length; outcome/status combinations; closed alert needs reopening; senior-only reopening with rationale; reopening suspends the label |
| Two-person rule | Self-confirmation; analyst confirming; wrong content hash; edited proposal invalidates an earlier hash; superseded version cannot be confirmed |
| Disagreements | Third-person independence; the consequential position must match one side; stale disputed decision recovered |
| Concurrency | Two simultaneous confirmations: one succeeds, the other gets AU409. Two simultaneous submissions: one succeeds, the other gets AU412. Same idempotency key at once: one decision, the second call is a replay. |
| Idempotency | Replay; key reuse with different content (AU409); replay after access is revoked (42501) |
| Supersession | Naming a decision that is not current is refused (AU409) |
| Immutability | Decisions, events and reviews cannot be updated; tables cannot be truncated |
| Actions | Template allow-list; recommendation must be in this alert's investigation; template must match the recommendation; enforcement wording refused; independent approval; stale expected status; reported, not verified, completion; invalid transitions |
| Candidates | Database hash equals the independent Python hash; tampered hash; same content renamed; simulated candidates never eligible; immutability; admin-only, hash-bound reviews; rejection is a veto; approval never activates |

## 4. What this validation does not show

- **Real users.** It does not show behaviour with real Supabase Auth users or real PostgREST requests. Those tests stay **deferred** until the test accounts exist and 009 is deployed.
- **pgvector.** It does not show the pgvector `vector(384)`, `<=>` and HNSW behaviour of 009 functions on Supabase.
- **Supabase-managed details.** It does not cover parts of the Supabase environment that the shims do not reproduce.

## 5. Revision 4 addendum (2026-12-17)

Revision 4 = Revision 3 + section 13b (finding F14, `phase9b_security_review.md` §2): trigger
`trg_alerts_status_maintenance` / function `aura_guard_status_maintenance` limits the service-role maintenance path
to `open` ↔ `under_review` on alerts with no decision in force or outstanding. Rollback drops both; the schema report
adds `status_maintenance_guard`.

| | SHA-256 |
|---|---|
| 009 Revision 4 | `995b0f44d09a2764378a1a1adfd6f2e8e02726e7ef236dd257df389416e22161` |
| 009 rollback (Revision 4) | `09d65c1f6ec1d0a014ba8ccda74dd13c040712693e3fda2a131474c00682a192` |

Local result: **545/545** (existing 55, new 56, 004 48, 005 56, 006 73, 007 7, 008 34, 009 202 incl. 11 new §F2
checks, 009-clean 14); standalone rerun after all API changes 545/545 in 160.7 s. The exact file was applied
byte-identically (harness verifies the SHA-256 before applying). Employee erasure cascades through all 009
records (probe: 19 dependent rows → 0). API-level tests on the same SQL: `test_phase9b_api_sql.py` 35/35.
