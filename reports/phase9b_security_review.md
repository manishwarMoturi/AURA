# Phase 9b security review: migration 009 Revision 4 and the Phase 9b API

**Scope:** the Revision 3 baseline you accepted, one database defect the new tests found (fixed in Revision 4), and the API layer built on top.

**Verdict:** no open finding. Revision 4 is ready for your review and deployment decision, together with the API (section 5).

| File | SHA-256 |
|---|---|
| `backend/database/migrations/proposed/009_human_centered_feedback.sql` (**Revision 4**) | `995b0f44d09a2764378a1a1adfd6f2e8e02726e7ef236dd257df389416e22161` |
| `backend/database/migrations/proposed/009_rollback.sql` | `09d65c1f6ec1d0a014ba8ccda74dd13c040712693e3fda2a131474c00682a192` |
| Revision 3 (accepted baseline, superseded) | `cefe66b7be36c2d884a51280015db656e80eb8b6d82fc09657ccdf508650938e` |

## 1. Findings F1–F13 (Revision 3)

These are unchanged; see `migration_009_validation_report.md`:
- the subquery CHECK replaced by `aura_config_valid()`;
- configuration publication frozen for every role;
- the legacy 003 retrieval bypass closed;
- employee-day eligibility;
- suspension on reopen;
- evidence digests;
- stale recovery;
- the minimum-evidence rule;
- table-level revokes;
- no service-role feedback insert;
- a single transaction;
- a byte-identical file in tests;
- validator EXECUTE for service_role.

## 2. New database finding (fixed in Revision 4)

**F14 (high). The service-role maintenance path could contradict human decisions.**

Revision 3 kept the approved 008 path that lets `service_role` (verified by both the database role and the JWT claim) set any alert status. A new Part B test ("the service-role maintenance path cannot create inconsistent eligibility") showed two problems:
- the service role could reopen or close an alert while its decision stayed in force;
- it could close or escalate an alert with no human decision at all.

**Fix (new section 13b):** the trigger `trg_alerts_status_maintenance`, function `aura_guard_status_maintenance`, which no application role can execute. For `service_role` it:
- refuses `closed_benign`, `closed_policy_violation`, `escalated` and `dismissed` (only structured decisions set these);
- refuses any status change while the alert has a decision in force or outstanding.

`open` ↔ `under_review` maintenance on undecided alerts still works and is audited.

**Also changed:**
- The rollback drops the trigger and function.
- The schema report exposes `status_maintenance_guard`.
- The API readiness check requires it, so a Revision 3 deployment reads as "incompatible".

**Regression:** 545/545 local checks, including 11 new Revision 4 checks. A standalone rerun after all changes also gave 545/545, in 160.7 s.

## 3. Part B targeted tests (actual 009 SQL, local)

| Requirement | Test(s) | Result |
|---|---|---|
| Duplicate evidence refs cannot satisfy the minimum count | One ref, and the same ref ×3, for a two-person decision → 422, no row written | pass |
| Evidence change concurrent with confirmation or resolution | Re-ingestion before confirmation → 412. Concurrent update racing a confirmation: only 201 or 412 occur, and the confirmed digest always equals the proposal's. | pass |
| Effective decision whose evidence later changes (documented policy) | It stays in force and eligible (it records what was reviewed). A correction supersedes it and binds new digests. | pass; policy in `human_centered_workflow.md` §3 |
| Authorisation rechecked during sensitive operations and idempotent replay | Revoked user's replay → API 404, direct RPC 42501. Reviewer revoked before confirmation → API 403/404, RPC 42501. | pass |
| Service-role path cannot create inconsistent eligibility or unaudited decisions | F14 guard. Service-role decision RPC, decision insert, feedback insert and deleting a decided alert → 42501. Maintenance is audited. | pass (after F14) |
| Direct PostgREST bypass | Analyst token: `alerts.status` update, `analyst_feedback` insert, decision insert/update, event delete, config insert, candidate insert, `aura_apply_status`, `aura_employee_day_label_at`, schema report → all refused (42501/42883) | pass |
| Forged or missing identity | Forged `service_role` claim with the authenticated DB role, anon, auditor, cross-dataset analyst, user with no access row → 42501 | pass |
| Historical cutoff consistency across SQL, Python, analytics and retrieval | Employee-day comparisons at every decision timestamp ±1 µs: SQL = Python, 0 mismatches. Analytics status counts = SQL. Retrieval returns exactly the eligible earlier days. | pass |
| No sensitive database details in API errors | Every error body from the run (≥ 30; statuses 403/404/409/410/412/422/428/503) scanned for SQL text, SQLSTATE, function or relation names and stack traces | pass |
| Employee erasure still works with 009 records | Service-role delete of a fixture employee removed all 19 dependent rows (decisions, events, status events, alerts, feedback) | pass (probe; used by the live-test cleanup) |

## 4. API-layer review

| # | Item | Resolution |
|---|---|---|
| A1 | Analyst decisions must never use the service key | Every review route uses `user_db` (the user's JWT). The only privileged read is the memory-id lookup for an alert that has already been authorised, because authenticated users cannot read `behavioral_memory` (a 003 design decision). There is no service fallback. |
| A2 | Status endpoint must not bypass structured decisions | PATCH accepts only `open` / `under_review`; other targets → 409 `structured_decision_required`. Legacy feedback POST → 410. The database revokes the direct paths regardless. |
| A3 | Error mapping | AU409 → 409 `workflow_conflict`, AU412 → 412, AU428 → 428, 40001/40P01/55P03 → 409 `retry_conflict`, missing function/table/column → 503 `schema_not_ready`. Database messages are never returned. |
| A4 | Readiness and schema compatibility | `/health/ready` checks `schema_009`: 12 tables with RLS, 11 RPCs (executable by authenticated users, not anon), effective privileges closed, publication frozen, the F14 guard present, and function body MD5s against the locally validated manifest `migration_009_expected_local.json`. Missing → 503 on every 9b route; incompatible or drifted → readiness degraded. |
| A5 | AU428 before authorisation (noted, not a defect) | A missing ETag is rejected before any row is read. An existing foreign alert and a random id give the same answer, so it is not an existence oracle (tested). |
| A6 | `source_user_id` withheld without cross-employee permission | The response schema had it required, which caused a 500. It is now optional (null); the database decides disclosure. |
| A7 | Coverage bucket `no_band` could read as low risk | Renamed `no_linked_assessment` |

## 5. Deployment dependency

009 closes the direct write paths the Phase 9 API used. This API version already uses the RPCs, so deploy 009 together with it.

After deployment, two existing live scripts expect different answers. Both now detect 009 and assert the matching contract:
- `test_api_live.py`: the service path is limited by the F14 guard;
- `test_supabase.py`: user status updates and feedback inserts are refused.

## 6. Remaining limitations (not defects)

- **Owner and administrator roles.** The table owner or the Supabase `postgres` role can disable triggers. The audit history is not tamper-proof against them.
- **No real users yet.** Identities were local stand-ins: locally minted ES256 tokens and emulated `request.jwt.claims`. Real Supabase Auth users are untested: 11 Phase 9 tests and 12 Phase 9b tests are deferred. **Phase 9b security validation is not complete.**
- **No pgvector locally.** Vector distance ran on a `real[]` stand-in, so `match_reviewed_incidents` on pgvector/HNSW is untested until deployment.
- **Notes regex is secondary.** The regex on action notes is defence in depth; the template allow-list is the primary control.
- **Analytics row cap.** Analytics read at most 20,000 rows per table, flagged `complete: false` above that.
