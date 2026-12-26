# Phase 9b API implementation report

**Status:** implemented and tested locally against the exact migration 009 Revision 4 SQL. Not deployed.

**Test layers.** Three kinds of tests are kept apart throughout:

| Layer | What it means | Result |
|---|---|---|
| `http_sql_local` | HTTP through the real API onto real 009 SQL in a throwaway PostgreSQL 17 | 35/35 |
| `sql_local` | Direct PostgREST-style SQL that bypasses the API | included above |
| `supabase_live_user` | Real users on Supabase | deferred |

## 1. Components

| File | Purpose |
|---|---|
| `backend/api/data/backend.py` | `rpc(fn, params, read_only)` on the PostgREST backend: the user's JWT, retried only when read-only. The in-memory backend raises `PGRST202`, so the API fails closed without 009. |
| `backend/api/errors.py` | SQLSTATE → HTTP map: AU409 → 409, AU412 → 412, AU428 → 428, 40001/40P01/55P03 → 409 `retry_conflict`, PGRST202/205/204, 42883/42P01/42703 → 503 `schema_not_ready`, 42501 → 403, 23xxx/22xxx → 422. Generic `detail`, never database text. |
| `backend/api/schemas/models.py` | Typed inputs (`StatusChangeV2`, `DecisionIn`, `ReviewIn`, `ResolutionIn`, `RationaleIn`, `ActionIn`, `ActionDecisionIn`, `CandidateReviewIn`, all `extra=forbid` and with no identity fields) and typed outputs (decisions, reviews, events, disagreements, resolutions, history, queues, actions, similar incidents, candidates, analytics) |
| `backend/api/data/review_gateway.py` | Column allow-lists and paged reads for the 009 tables. It computes `in_force`, and `decision_detail` uses the content hash as its ETag. |
| `backend/api/routers/review.py` | 23 new operations (below), with the router-level dependency `require_schema_009` |
| `backend/api/routers/alerts.py` | PATCH status → `aura_change_alert_status` RPC (`open` / `under_review` only); POST feedback → 410; `decision_targets` added to alert detail |
| `backend/api/workflow.py` | Direct targets vs decision targets; reopen rules |
| `backend/api/schema_check.py`, `runtime.schema_009()` | Readiness check of the deployed 009 schema. It is cached for 60 s and compares function body MD5s with `migration_009_expected_local.json`. |
| `backend/services/feedback/analytics.py` | Feedback analytics (Part C) |
| `backend/services/feedback/learning.py` | Offline learning policy (Part D) |

## 2. Operations (`/api/v1`; all require a verified Supabase JWT)

| Method and path | Roles | Notes |
|---|---|---|
| PATCH `/alerts/{id}/status` | analyst+ (reopen: senior+) | `If-Match`; `open`/`under_review` only; reopen needs a rationale and suspends the decision in force |
| POST `/alerts/{id}/feedback` | — | 410 `use_structured_decisions` |
| POST `/alerts/{id}/decisions` | analyst, senior, admin | `If-Match` or `Idempotency-Key`; 201, or 200 on replay |
| GET `/alerts/{id}/decisions`, `/alerts/{id}/history` | data roles + auditor | Immutable history |
| GET `/decisions`, `/decisions/{id}` | data roles + auditor | ETag = content hash |
| POST `/decisions/{id}/reviews` | senior, admin | `If-Match: "<content_hash>"`; confirm, reject or disagree; self-review 403 |
| POST `/decisions/{id}/withdraw`, `/decisions/{id}/void-stale` | proposer / senior | Rationale required |
| POST `/alerts/{id}/urgent-review` | analyst+ | Changes no status |
| GET `/disagreements`, `/disagreements/{id}` | data roles + auditor | |
| POST `/disagreements/{id}/resolution` | senior, admin (third person) | 403 `resolver_not_independent` |
| GET `/review-queues/{queue}` | per queue | 7 queues (see the frontend contract) |
| GET `/action-templates`; POST `/alerts/{id}/actions`; GET `/actions`, `/actions/{id}`; POST `/actions/{id}/decision` | as in the workflow | Advisory only; completion `reported_not_verified` |
| GET `/alerts/{id}/similar-reviewed` | data roles | Detection-time view by default; cross-employee needs the grant |
| GET `/feedback/analytics` | data roles + auditor | feedback_eligibility_v1 |
| GET `/candidates`, `/candidates/{version}` | data roles + auditor | ETag = config SHA-256 |
| POST `/candidates/{version}/reviews` | admin | `If-Match`; simulated candidates → 422; **no activation endpoint** |

- **Pagination:** keyset cursors with an id tie-breaker (`created_at` for candidates), validated and scoped to the caller's datasets.
- **OpenAPI:** `reports/phase9b_openapi.json` (also saved as `phase9_openapi.json`, the current spec). The contract test checks that all 24 Phase 9b operations exist, are authenticated, and that no activation, publication or rescoring path exists.

## 3. Concurrency and idempotency

- **Compare-and-set in the database.** Alert ETag (`p_expected_updated_at`), decision content hash and action `expected_status` are compared inside the RPC under row locks. An If-Match check followed by an unconditional update is never used.
- **Idempotency keys.** Keys are serialised per user with an advisory lock. A replay re-checks authorisation first, and the same key with different content gets 409.
- **Tests:**
  - 4 concurrent identical submissions → exactly 1 created;
  - 3 concurrent confirmations → exactly 1 succeeds;
  - a concurrent evidence update during confirmation → 201 or 412 only.

## 4. Changes visible to existing API consumers

| Before (Phase 9) | Now |
|---|---|
| PATCH status to any allowed target | `open`/`under_review` only; other targets 409 `structured_decision_required` with `decision_targets`; reopen needs `rationale` |
| POST `/alerts/{id}/feedback` | 410; use `POST /alerts/{id}/decisions` |
| No 009 → feature works | No 009 → 503 `schema_not_ready` (`Retry-After: 60`) on every Phase 9b route; readiness `schema_009: missing` |

Phase 9 tests of the retired behaviour now assert the new contract:
- `test_api_endpoints`: 2 tests rewritten;
- `test_api_authorization`: 2;
- `test_api_contracts`: 1 updated and 1 added;
- `test_api_auth`: the revocation probe now uses a fresh-check write route.

## 5. Results

| Suite | Category | Result |
|---|---|---|
| `test_phase9b_api_sql.py` | http_sql_local / sql_local / synthetic_unit | 35 pass, 0 fail, 2 deferred (live) |
| `test_feedback_learning.py` | synthetic_unit / offline_experiment | 9 / 0 |
| `test_api_auth` / `authorization` / `endpoints` / `contracts` | synthetic_unit | 22 / 16 (+1 deferred) / 29 / 10, all 0 fail |
| `validate_migrations_local.py` (Revision 4) | sql_local | 545 / 545 |
| Earlier-phase offline regression (26 suites) | mixed | All exit 0. One transient timeout of a nested validator in the batch run passed on standalone rerun (`phase9b_test_results.json`). |
| `test_phase9b_live.py` | supabase_live_user | 12 deferred (009 not deployed, no accounts) |

**Performance.** About 0.1 s per PostgREST-emulated call locally (psql process per request); the full suite takes about 290 s. This is not representative of Supabase latency, which will be measured in the live run.

## 6. Reproduce

```text
venv/Scripts/python.exe scripts/test_phase9b_api_sql.py          # needs PostgreSQL 17 binaries (local throwaway cluster)
venv/Scripts/python.exe scripts/validate_migrations_local.py
sh scripts/run_phase9b_regression.sh > reports/phase9b_regression.log
venv/Scripts/python.exe scripts/test_phase9b_live.py [--execute]  # after deployment + accounts
```
