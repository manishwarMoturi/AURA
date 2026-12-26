# Phase 9 backend implementation report: AURA FastAPI service

Date: 2026-12-17. API version `phase9_api_v1.0`. Status: **implemented and tested offline and against live
Supabase through the service-role path. Live user-identity authorization is still deferred**, so Phase 9
security validation is **not complete** (`phase9_security_review.md`).

No model was retrained, no threshold or `risk_v1.0` setting changed, no migration was deployed by Claude (the user deployed the approved 008), no external
LLM was called, and no React code was started.

## 1. What was built

A FastAPI service (`backend/api/`, 2,811 lines, 23 modules) that exposes the existing AURA intelligence to
an authenticated frontend. It reads the results earlier phases stored in Supabase and calls the Phase 8
investigation service for on-demand timelines. It adds no new analytics.

| Layer | Modules | Responsibility |
|---|---|---|
| App | `main.py`, `settings.py`, `runtime.py` | app factory, lifespan, typed settings (refuses wildcard CORS and external LLMs at startup), shared services loaded once |
| Security | `security/jwt.py`, `security/principal.py`, `security/dependencies.py` | ES256 JWKS verification; principal from `aura_user_access`; role and dataset dependencies; `user_db()` / `privileged()` |
| Data | `data/backend.py`, `data/gateway.py` | per-request PostgREST clients (user token, or secret + actor header), shared credential-free connection pool, column allow-lists, scoped queries, atomic compare-and-set |
| HTTP | `middleware.py`, `errors.py`, `limits.py`, `pagination.py` | request ids, size limits, security headers, RFC 9457 errors, rate limits, investigation slots, signed keyset cursors |
| Domain | `workflow.py`, `schemas/models.py` | alert transition table and ETags; Pydantic request and response models with disclaimers |
| Routes | `routers/core.py`, `alerts.py`, `investigations.py`, `governance.py` | 30 operations on 28 paths (`phase9_api_catalog.md`) |

Run it with:

```
venv\Scripts\python.exe -m uvicorn backend.api.main:app --workers 1 --port 8000
```

Set `AURA_API_ENV=development` to serve `/docs`.

## 2. Reuse of existing services

| Existing component | Used by |
|---|---|
| Supabase tables from Phases 5–8 (features, baselines, detections, assessments, agents, alerts, investigations) | read endpoints, through the gateway with the user's token |
| `InvestigationService`, `TimelineBuilder`, sequence rules, `AttackMapper`, `NistRecommender` (Phase 8) | `POST /investigations`, `/persist`, `/evidence` |
| `to_rows` / timeline identity (Phase 8 persistence) | the API stores investigations with the same identities as the Phase 8 live run (tested on CCL0068) |
| ATT&CK v20.1 and NIST knowledge bases | framework lookups |
| Stored threshold and scoring versions | dashboard `versions`, detection `threshold_value`; nothing is hard-coded |

ML inference, SHAP, UEBA and agents are not re-run per request: their stored outputs are served as they are.

## 3. Key decisions (as approved)

- **User-token reads with RLS, plus application checks.** There is no service-role fallback. The secret is
  used in six named operations only (security review §3).
- **Any authorized analyst may review alerts in their datasets.** No assignment column and no migration.
- **Atomic optimistic concurrency** for status changes: one conditional UPDATE keyed on status and
  `updated_at` (the ETag).
- **Synchronous investigations**, bounded to 2 workers, 1 per user, a 10 s deadline and a 30-day window.
  There is no 202/job API, because there is no real job lifecycle behind it.
- **Latest risk** is the assessment with the greatest date for the current scoring version. A missing
  band is shown as missing, never as low.
- **One Uvicorn worker.** Rate limits, caches and slots are in-process.

## 4. Dependencies

`requirements-api.txt` pins with SHA-256 hashes: fastapi 0.165.2, uvicorn 0.56.0, starlette 1.10.0 and
opentelemetry-api 1.46.1 (a hard fastapi dependency; a no-op without an SDK, and `OTEL_SDK_DISABLED=true`).
Twelve existing transitive packages are pinned at their installed versions; nothing was upgraded.

- Packages were checked against PyPI metadata and upstream `pyproject` files.
- Releases less than 7 days old were rejected (fastapi 0.168.1, uvicorn 0.58.0).
- Dry run first, then `pip install --require-hashes --no-deps`.
- The environment was saved before and after (`reports/env/pip_freeze_{before,after}_phase9.txt`; the diff
  is exactly the 4 new packages).
- `pip check`: no broken requirements.
- No Celery, Redis, Kafka or additional database.

## 5. Database

**Nothing was deployed in Phase 9.**

- **Migration 007 reconciliation:** the rule is present and enforced live, and all 33 rows satisfy it. The
  exact definition and whether 007 itself was run cannot be read through the API; a read-only SQL query is
  provided (security review §7). 007 only adds the constraint if one with that name is missing, so it would
  not repair a wrong same-named definition.
- **Gap found:** 003 lets an analyst set any of the six alert statuses directly through PostgREST, so
  transitions are enforced only by the API. `migrations/008_alert_workflow.sql` adds a status
  trigger that fails closed: only the table owner, a superuser or a verified `service_role` session (database role *and* JWT claim) bypass it; every authenticated user is enforced, with NULL or unauthorized application roles refused and NULL-safe conditions (34/34 local checks; full suite 329/329; SHA-256 `63f6d373…d6da`). **Deployed by the user on 2026-12-17; installed and verified live through the service path (catalog check pending the user's read-only query; real-user refusal pending test accounts).**

## 6. Problems found and fixed during this phase

| Problem | Effect | Fix |
|---|---|---|
| A new TLS connection per database call | live reads took 1–2 s; uncached dashboard 6.9 s | one shared HTTP connection pool with no default headers and a reject-all cookie policy; credentials stay per request (tested on the wire). Live reads now 0.2–1.0 s, dashboard 1.8 s |
| HTTP/2 streams dropped on a fresh shared connection | intermittent 503 on the first dashboard load | HTTP/1.1 pool, plus one retry for **reads only** on connection errors; writes and timeouts are never retried (tested) |
| Inherited `AURA_API_AUTOLOAD=0` in the benchmark's Uvicorn child | server never became ready | benchmark sets it explicitly |
| `test_risk_integration` pinned "exactly 11 tables" | false failure after 005/006 added 6 tables | test now requires the 11 post-004 tables; 21/21 |
| `live_invariance_check` did not know the self-test actors | 12, later 46, unexplained audit rows | counts audit rows per known self-test actor, after the snapshot time only; `all_unchanged: true` with all 81 rows accounted for |
| Live threshold stored as 0.927122175693512 | exact-equality test failed against 0.9271 | tests compare at 4 decimals; the stored value is untouched |

## 7. Tests

| Suite | Category | Pass | Fail | Blocked / deferred |
|---|---|---|---|---|
| `test_api_auth.py` | synthetic_unit | 22 | 0 | 0 |
| `test_api_authorization.py` | synthetic_unit | 16 | 0 | 1 deferred (11 live identity tests) |
| `test_api_endpoints.py` | synthetic_unit + cert_integration | 31 | 0 | 0 |
| `test_api_contracts.py` | synthetic_unit (OpenAPI) | 9 | 0 | 0 |
| `test_api_live.py` | supabase_live_service (**not user RLS**) | 17 | 0 | 1 deferred |
| **Phase 9 API total** | | **95** | **0** | **2 deferred** |
| `validate_migrations_local.py` | sql_local | 329 | 0 | 0 |
| Earlier-phase regression (25 suites) | mixed | 429 | 0 | 23 blocked, 1 deferred |

The 23 blocked regression tests: 11 deferred identity tests in `test_supabase.py`; 3 external-API checks
(not authorized); 4 live 005 checks and 4 live 006 checks that run only with `--live` and passed live in
Phases 7a and 8; and the deferred identity markers in those suites. Details, per test, are in
`phase9_test_results.json`.

What the synthetic tests cover:

- **Tokens:** expired, tampered, wrong issuer or audience, unknown key, HS256 and `none`, anonymous and
  service-role tokens, bad subject.
- **Authorization:** role × endpoint, dataset isolation, foreign-object 404s, 40 concurrent requests from
  two users, cache scoping, permission revocation, no fallback, admin guards incl. last admin.
- **Alerts and feedback:** transitions, ETag 428/412, 12-way and live 8-way compare-and-set (exactly one
  winner), feedback impersonation.
- **Investigations:** temporal integrity (CCL0068), identity equal to Phase 8, evidence restrictions,
  authorized cache hits, partial-save detection and repair, deadline and slot behaviour.
- **HTTP:** size and type limits, error redaction, pagination and cursor tampering.

## 8. Invariance (live, read-only: `live_invariance_phase9.json`)

Unchanged: 671 risk assessments (content fingerprint), 24 alerts (fingerprint; all still `open`), 3,355
agent and consensus rows (by name and content), 12 investigation timelines, 33 mappings, 187
recommendations, 16 employees, 960 feature days, 6,720 baselines, 960 memories, 671 detections, the stored
`risk_v1.0` configuration, and all model and configuration file hashes (XGBoost, Random Forest, Isolation
Forest, feature schema, metadata, scoring config, normalization tables, CERT-SLM-v1, MiniLM).

**Expected fixture changes, reported separately:** 109 audit rows since the Phase 7a reference.

- 35 from the approved Phase 8 persistence.
- 42 from the Phase 9 live API test runs (actors `aura-phase9-livetest` 30, `api-livetest:admin` 12). Each run
  creates and deletes a temporary `aura_selftest_api` employee, alert and feedback row. The post-008 run
  adds six service-path status changes on that temporary alert.
- 32 from two runs of the Phase 5 `test_supabase.py` live self-test (own namespace, cleaned up).
- `llm_invocations`: 1 row, from the Phase 7a append-only self-test.

`analyst_feedback` is back to 0 rows: every test feedback row was deleted with its fixture.

## 9. Deliverables

- Code: `backend/api/` (23 modules); migration `backend/database/migrations/008_alert_workflow.sql` (approved 2026-12-17).
- Tests: `scripts/test_api_auth.py`, `test_api_authorization.py`, `test_api_endpoints.py`,
  `test_api_contracts.py`, `test_api_live.py`, `api_test_common.py`, `benchmark_api.py`.
- Reports:
  - `phase9_backend_implementation_report.md` (this file)
  - `phase9_api_catalog.md`
  - `phase9_security_review.md`
  - `phase9_test_results.json`
  - `phase9_performance_report.md` and `phase9_performance.json`
  - `phase9_live_latency.json`
  - `frontend_integration_contract.md`
  - `auth_test_account_setup.md`
  - `phase9_openapi.json`
  - `live_invariance_phase9.json`
  - `research_evidence_manifest.md` (updated)

## 10. Open items (need the user)

1. **Create the four Supabase Auth test accounts** (`auth_test_account_setup.md`), then run the 11
   deferred tests and add the API-level live identity tests. Phase 9 security validation is incomplete until then.
2. **Run the read-only** `scripts/sql/verify_008_readonly.sql` in the SQL Editor and send the output (confirms SECURITY INVOKER, privileges, deployed body hash, alerts policies, and the 007 definition).
4. Then: Phase 9 review and approval before any React work.
