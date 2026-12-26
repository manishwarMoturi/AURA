# Phase 9 security review: AURA FastAPI backend

**Status: implemented and tested with synthetic identities. Not yet validated with real signed-in Supabase users.**
The 11 identity-based live authorization tests remain **deferred** because the four Supabase Auth test
accounts do not exist yet (`reports/auth_test_account_setup.md`). Until they pass, Phase 9 security
validation is **not complete**. Service-role live tests are reported separately and are not evidence of
user-level RLS behaviour.

Date: 2026-12-17. API version `phase9_api_v1.0`.

---

## 1. Trust boundaries

| Party | Holds | Can reach |
|---|---|---|
| Browser / React app (future) | the user's Supabase access token, the publishable key | the AURA API only (`/api/v1`) |
| AURA API process | publishable key, server secret key (`.env`, never returned) | Supabase PostgREST, local Parquet event index, local models |
| Supabase | JWT signing keys, RLS policies, audit triggers | — |

The secret key never leaves the API process. No endpoint, error, log line, OpenAPI example or report
contains it; `scripts/test_supabase.py` scans every report, log and local snapshot for both keys (pass).

## 2. Authentication (`backend/api/security/jwt.py`)

Verified against the live project: the JWKS publishes **one ES256 key** (asymmetric). The verifier:

- accepts only the algorithms in `AURA_JWT_ALGORITHMS` (default `ES256`); refuses to start with `HS*` or `none`;
- requires a `kid` in the header, finds it in the JWKS, and requires the key's own `alg` to match;
- requires `exp`, `iat`, `sub`, `aud`, `iss`, `role`; checks issuer `<SUPABASE_URL>/auth/v1` and audience
  `authenticated`; applies `exp` / `nbf` with 30 s leeway;
- rejects `role != authenticated` (service-role or anon tokens, the publishable key, the secret key), anonymous
  sign-ins (`is_anonymous`), and non-UUID subjects;
- fetches the JWKS with a 5 s timeout, caches it for 10 min, refreshes on an unknown `kid` at most once per
  60 s, and **fails closed** (401 `jwks_unavailable`) when keys cannot be fetched.

`user_metadata` and `app_metadata` are never read for authorization.

## 3. Authorization

**Source of truth:** `aura_user_access` (role, allowed datasets, reviewed-incident grant). The row is read by
the verified `sub` only. 003 grants `authenticated` no privileges on that table, so this one lookup uses the
server key; it reads exactly one row and cannot be steered by request input.

**Two layers on every data read:**
1. **Application layer:** role check per endpoint and dataset scoping in the gateway. Foreign-dataset object
   ids return **404, not 403**, so existence is not disclosed.
2. **Database layer:** reads use a **new PostgREST client per request carrying the user's own token**, so
   Supabase RLS (001–006) applies again.

There is **no service-role fallback**: if the user client fails, the request fails (tested:
`no service-role fallback`). The secret key is used only in these explicitly named operations:

| Operation | Why it needs the secret | Guard |
|---|---|---|
| Principal lookup (`authz-lookup`) | no `authenticated` grant on `aura_user_access` | verified `sub` only, 1 row |
| `GET /admin/users` | same | admin, fresh check |
| `PUT /admin/users/{id}/access` | same | admin, fresh check, rules in §5 |
| `DELETE /admin/users/{id}/access` | same | admin, fresh check, rules in §5 |
| `POST /investigations/persist` | 006 grants inserts on investigation tables to the service role only | analyst/senior/admin, fresh check, employee scope checked first with the user client |
| `POST /investigations/evidence` | reads only the **local** event index (no database) | senior_analyst/admin, fresh check |

Every privileged write sends `x-aura-actor: api:<user uuid>:<purpose>`, which `aura_audit_actor()` records,
so audit rows name the human, not "service_role".

**Revocation delay.** Reads use a principal cache with a **30 s TTL**, so a revoked or downgraded user can keep
reading for up to 30 s. Every write (status change, feedback, persistence, evidence, admin) re-reads
`aura_user_access` first (`fresh=True`), so writes take effect immediately. Admin changes also invalidate the
cache entry for the affected user.

**Role matrix (application layer)**

| Endpoint group | analyst | senior_analyst | auditor | admin |
|---|---|---|---|---|
| `/me`, framework lookups | ✓ | ✓ | ✓ | ✓ |
| dashboard, employees, risk, detections, agents, stored investigations | ✓ (own datasets) | ✓ | ✗ | ✓ |
| alert status, feedback | ✓ (own datasets) | ✓ | ✗ | ✓ |
| reopen a closed/dismissed alert | ✗ | ✓ | ✗ | ✓ |
| on-demand / persist investigation | ✓ | ✓ | ✗ | ✓ |
| raw evidence resolution | ✗ | ✓ | ✗ | ✓ |
| audit logs | ✗ | ✗ | ✓ | ✓ |
| user-access management | ✗ | ✗ | ✗ | ✓ |

No endpoint changes scoring configuration, thresholds, models or risk scores.

## 4. Alert workflow and feedback

- Statuses are the six allowed by the 001 CHECK constraint. The API invents none.
- Transitions: open → under_review / dismissed; under_review → open / escalated / closed_benign /
  closed_policy_violation / dismissed; escalated → under_review / closed_benign / closed_policy_violation;
  closed_* / dismissed → under_review (**senior_analyst or admin only**).
- **Atomic optimistic concurrency.** `PATCH /alerts/{id}/status` needs `If-Match` (428 without it). The update
  is a single statement, `UPDATE alerts SET status=… WHERE id=… AND status=<expected> AND updated_at=<etag>`,
  run with the user's token. Zero affected rows means 412. There is no read-then-write window.
  Tested: 12 concurrent in-memory updates and **8 concurrent live updates** with the same ETag → exactly one 200.
- Feedback: the body cannot carry `analyst_id` (422 on extra fields). The stored value is the verified `sub`.
  The 003 policy `feedback_insert_own` enforces the same in the database. Feedback triggers no retraining,
  rescoring or semantic activation, and notes are never sent to any LLM (external calls are disabled anyway).

**Gap: transitions are not enforced by the database.** 003 lets an authenticated analyst
`UPDATE alerts SET status` to any of the six values directly through PostgREST, bypassing the API's
transition table (RLS checks role and dataset, not the transition). The fix (migration 008, §7) was approved on 2026-12-17; until it is verified live, this gap remains.

## 5. User-access administration

`PUT` / `DELETE /admin/users/{id}/access` (admin only, fresh check):

- explicit body schema (`extra=forbid`): no mass assignment of `user_id`, timestamps or unknown fields;
- an admin cannot modify or remove themselves (no self-escalation or self-lockout);
- unknown datasets → 422; the cross-employee grant requires `senior_analyst` or `admin`; auditors get no datasets;
- the last remaining admin cannot be downgraded or removed (409; race-tested);
- every change is audited by the 003 trigger with the human actor header.

## 6. Hardening

| Control | Implementation |
|---|---|
| CORS | explicit origins (`AURA_CORS_ORIGINS`, default `http://localhost:5173`); startup refuses `*`; no credentials mode (bearer tokens, not cookies) |
| Body limits | 64 KiB; 413 by Content-Length or streamed size; 415 for non-JSON writes |
| Validation | Pydantic models; `extra=forbid` on inputs; UUID path ids (invalid → 404) |
| Errors | RFC 9457 `application/problem+json` with `request_id`; no SQL, stack traces, table names or keys |
| Caching | `Cache-Control: no-store` on every API response |
| Headers | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, restrictive CSP |
| Rate limits | 120 req/min per user; 30 investigations/min per user; 429 + `Retry-After` |
| Concurrency | 2 investigation workers process-wide, 1 per user, 10 s deadline (504; the slot stays held until the worker really finishes, so timeouts cannot pile up work) |
| Docs | `/docs` and `/openapi.json` only when `AURA_API_ENV=development` |
| Logs | method, path, status, duration and request id only; no bodies, tokens or feedback text |
| External LLMs | startup refuses `AURA_EXTERNAL_LLM_ALLOWED=true`; no LLM call exists in any API route |
| Connection pool | one shared HTTP/1.1 pool with **no default headers** and a **reject-all cookie policy**; each request's credentials are attached per request (tested on the wire: 24 concurrent requests from 2 users and the service path, each carrying only its own credentials, no cookies stored or replayed). Reads retry once on a dropped connection; writes never retry |

## 7. Database changes: status and proposals

**Migrations 001–007 are unchanged in the repository.** Migration 008 was approved and deployed by the user on 2026-12-17 (SQL Editor); Claude deployed nothing.

### Migration 007 reconciliation (`am_post_assessment_phase`)

| Question | Finding | How established |
|---|---|---|
| Is the constraint present live? | Yes, by name | `aura_timeline_schema_report()` lists it |
| Is it enforced? | Yes | live probe: an `attack_mappings` row with `post_assessment_context=true, phase='assessed_day'` was **rejected** |
| Do existing rows satisfy it? | Yes: 0 of 33 violate; 2 rows are post-assessment, both `phase='after'` | live read |
| Exact definition and `convalidated` | **Not readable through PostgREST** | needs the query below |
| Was 007 itself run? | **Unknown.** SQL Editor runs leave no record AURA can read. The repository's 006 already contains the constraint inline (line 127), so it may have come from 006 or from 007 | — |
| Would 007 repair a wrong definition? | **No.** 007 adds the constraint only if no constraint *of that name* exists. A same-named constraint with a different definition would be left as is | read of `007_post_assessment_phase.sql` |

The behaviour seen live matches `check (not post_assessment_context or phase = 'after')` for every case
tested. To settle the exact definition, run this **read-only** query in the SQL Editor:

```sql
select conname, pg_get_constraintdef(oid) as definition, convalidated
from pg_constraint where conname = 'am_post_assessment_phase';
```

Expected: `CHECK ((NOT post_assessment_context) OR (phase = 'after'::text))`, `convalidated = true`.
If it differs, a corrective migration (drop and re-add by name) will be proposed for approval; none is needed otherwise.

### Migration 008: database-enforced alert transitions (deployed 2026-12-17 by the user)

`backend/database/migrations/008_alert_workflow.sql`, SHA-256 `63f6d373c063893da0406ef992b7ec25b5ea0c59053e33e9efcf2d4aa77cd6da`. It adds one `BEFORE UPDATE OF status`
trigger on `alerts` and changes no rows. Revised on 2026-12-17 to **fail closed**, before deployment:

| Caller (decided on `current_user`, the real database role) | Result |
|---|---|
| Owner of `public.alerts` (SQL Editor `postgres`) or a superuser | not restricted (maintenance) |
| `service_role` **and** JWT role claim `service_role` | not restricted (backend pipeline) |
| `service_role` with a missing or different claim | **refused** (42501) |
| `authenticated`, any claims (incl. a forged `service_role` claim, malformed or missing claims) | **always enforced** |
| … with application role NULL or not analyst / senior_analyst / admin | **refused** (42501) |
| … with a permitted role | §4 transition table, NULL-safe (`coalesce(…, false)`): a NULL never lets an update through (23514) |
| any other database role (anon, authenticator, custom) | **refused** (42501) |

The function is `SECURITY INVOKER`, so it sees the caller's real role (a definer function sees its owner),
and has a fixed `search_path`. EXECUTE is revoked from client roles; PostgreSQL does not check it when a
trigger fires. Live audit rows (`service_role:<actor>`) show the live backend requests carry the
`service_role` claim, so the pipeline is not blocked.

**What the earlier draft got wrong:** it skipped enforcement whenever the JWT claim was not exactly
`authenticated`, so a missing or unexpected claim bypassed the check. Its reopen test evaluated to NULL
for a user without an application role, and `IF NULL` does not raise, so the reopen was allowed.

**Validation:** 34 checks for 008 (17 original, 15 for the corrections, 2 that tie the stored function body and the read-only verification query to the file; full suite 329/329). As a
regression check, the 15 new checks were run against the earlier draft: **11 failed**, including the NULL-role
reopen (it succeeded) and the forged-claim bypass (it skipped review to `closed_policy_violation`). Tests
that need the trigger itself, not RLS, to refuse open RLS temporarily inside a transaction that is rolled
back; a final check confirms nothing persisted.

**Live verification (2026-12-17):**

| Check | Result | How |
|---|---|---|
| Deployed file | SHA-256 `63f6d373c063893da0406ef992b7ec25b5ea0c59053e33e9efcf2d4aa77cd6da` (the file the user ran from the clipboard; clipboard hash verified equal) | local |
| Trigger `trg_alerts_transition` installed on `alerts` | **yes** | `aura_risk_schema_report()` |
| Earlier `alerts` triggers (updated_at, risk check, timeline, two audit triggers) and all 10 constraints | **all present** | same |
| Verified backend may make any transition (incl. open → closed_policy_violation) | **yes**: pipeline not blocked | live fixture, service path |
| Anonymous (publishable key) status update | **refused** (42501), status unchanged | live |
| Ingestion keeps analyst status; risk-score attachment keeps review status | **pass** | `test_supabase.py`, `test_risk_integration.py` (live) |
| SECURITY INVOKER, function config and EXECUTE privileges, body hash, alerts RLS policies and grants | **pending**: not readable through PostgREST; the user runs `scripts/sql/verify_008_readonly.sql` (read-only). Expected body `md5(prosrc)` = `34dbd5a7abca69670b03ae1cccb51329`; expected values in `reports/migration_008_expected_local.json` | SQL Editor |
| Refusal of real signed-in users (analyst skipping review, no-role user, auditor) | **not tested live**: needs the Supabase Auth test accounts. Verified locally only (34/34) | deferred |

Until real-user tests run, enforcement for signed-in users is established by local validation and by the
installed trigger, not by a live refusal. Once deployed, the API maps trigger refusals to 403 (42501) or 422 (23514);
the API's own checks normally answer first with 409.

## 8. Tests

| Suite | Category | Result |
|---|---|---|
| `test_api_auth.py` | synthetic_unit | 22 pass |
| `test_api_authorization.py` | synthetic_unit | 16 pass, 1 deferred (the 11 live identity tests) |
| `test_api_endpoints.py` | synthetic_unit + cert_integration | 31 pass |
| `test_api_contracts.py` | synthetic_unit | 9 pass |
| `test_api_live.py` | **supabase_live_service** (secret-key path; **not** user RLS) | 17 pass (incl. 3 live 008 checks), 1 deferred |
| `validate_migrations_local.py` | sql_local (PostgreSQL 17, simulated JWT claims) | 329/329 (008: 34) |

Synthetic identities use a locally generated ES256 key and an in-memory backend that **simulates** the
003–006 policies. That shows the API logic is right; it does not show that the live policies behave the
same. Only the deferred tests with real accounts can show that.

## 9. Residual risks and limitations

1. **Real user RLS untested live** (11 deferred tests). Highest-priority open item.
2. **Transition enforcement for real users is verified locally only.** 008 is installed live; a live refusal needs the test accounts.
3. **30 s read revocation window** (writes are immediate).
4. **Cursors are signed with a per-process key**: they are invalid after a restart (client gets 422 `invalid_cursor` and restarts paging).
5. **In-process rate limits and caches**: correct for the single-worker deployment; they would not be shared across several workers or hosts.
6. **Service-key operations depend on application checks.** RLS does not protect the privileged paths in §3; the API's role, scope and fresh checks do. This is the intended design and the reason that list is short.
7. **Audit log is not tamper-proof.** Application roles cannot update, delete or truncate it, but the database owner and Supabase project administrators can.
8. **Shared-provenance data.** The CERT r4.2 subset used for integration tests shares provenance with the training data; nothing here is external validation of detection performance.
