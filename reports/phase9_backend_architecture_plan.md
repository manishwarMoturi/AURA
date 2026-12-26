# AURA Phase 9: FastAPI backend architecture plan

**Status:** design only, for approval. No FastAPI or React code has been written and no packages have
been installed. The plan wraps the existing services; it adds no model, changes no score, threshold or
`risk_v1.0` setting, and keeps external LLM providers disabled.

## 1. Principles

1. **Wrap, don't reimplement.** Every endpoint calls an existing service: `BehavioralAnalysisService`,
   `RiskScoringEngine` / `RiskAssessmentService`, `AgentOrchestrator`, `InvestigationService`,
   `SupabaseRepository`, `LLMRouter`. The API layer only handles authentication, authorization,
   validation, paging, errors and audit.
2. **Two locks on every read.** Requests run under the caller's identity: an `AccessContext` check in
   Python *and* PostgreSQL RLS through a per-request Supabase client that carries the user's JWT. The
   service-role client is used only for operations no user role can perform under RLS (for example
   running the intelligence pipeline). Those are gated by `AccessContext` first and audited.
3. **The secret key never leaves the server.** The React app receives only the Supabase URL and the
   publishable key, for sign-in. Every data call goes through the API.
4. **Decision support only.** No endpoint makes or records an employment or disciplinary decision. Scores
   are labelled as review priorities, not probabilities. Disclaimers travel in the response payloads.
5. **Read-mostly over frozen results.** Stored risk assessments, agent results and alerts are served as
   they are. On-demand computation is limited to investigations (timelines) and optional narratives.

## 2. Dependencies (to install only after approval, pinned with hashes)

| Package | Purpose | Status |
|---|---|---|
| `fastapi` | API framework, OpenAPI | not installed |
| `uvicorn` (standard extras off; `h11` only) | ASGI server | not installed |
| `starlette` | pulled in by FastAPI | not installed |
| `pydantic` 2.14.4 | request/response models | installed |
| `PyJWT` 2.15.1 + `cryptography` 51.0.1 | JWT verification with JWKS (ES256/RS256) | installed |
| `httpx` 0.28.1 | FastAPI `TestClient`, JWKS fetch | installed |
| `supabase` 2.34.2 | per-request user client and service client | installed |

No rate-limiting or caching library is needed: the existing `RateLimiter` / LRU patterns are reused. As
in Phase 7a, each new package is verified (metadata, upstream repository, hashes) before installation,
and `pip check` plus all existing suites run afterwards.

## 3. Application structure

```text
backend/
  api/
    main.py                 app factory: middleware, routers, exception handlers, lifespan
    settings.py             API settings (CORS origins, limits); reuses backend.core.config
    lifespan.py             loads models/services ONCE at startup (torch before xgboost, as today)
    security/
      jwt.py                Supabase JWT verification (JWKS, iss/aud/exp/nbf, alg allow-list)
      principal.py          Principal -> AccessContext (role and datasets read from aura_user_access)
      dependencies.py       get_principal, require_role(...), require_dataset(...), user_db(), service_db()
    middleware/
      request_id.py         X-Request-ID, structured access log (no bodies, no tokens)
      limits.py             body-size limit, per-user and global concurrency, timeouts
    errors.py               problem+json error model and handlers
    pagination.py           cursor and offset paging, sort/filter whitelist parsing
    audit.py                API audit helper (DB audit_logs via RLS-safe RPC or service path)
    schemas/                Pydantic response/request models (one module per resource)
    routers/
      health.py  me.py  dashboard.py  employees.py  risk.py  alerts.py  feedback.py
      agents.py  investigations.py  frameworks.py  audit.py  admin.py
scripts/
  test_api_auth.py  test_api_authorization.py  test_api_endpoints.py  test_api_contracts.py
```

Services are created once in `lifespan` and handed to routers through dependencies, so loading
XGBoost, MiniLM and the event index happens once per process, not per request.

## 4. Authentication: Supabase Auth and JWT verification

* The React app signs in with Supabase Auth (email/password or SSO later), using the publishable key.
  It sends `Authorization: Bearer <access_token>` to the API.
* `jwt.py` verifies each token locally:
  * keys from `SUPABASE_JWKS_URL` through `PyJWKClient`, cached with a TTL and refreshed on an unknown
    `kid`;
  * algorithm allow-list `ES256` / `RS256` (HS256 legacy secrets refused unless explicitly configured);
  * required claims `sub`, `exp`, `iat`, `iss` (= `<SUPABASE_URL>/auth/v1`), `aud` (= `authenticated`),
    `role` (= `authenticated`); leeway of 30 s or less;
  * reject anonymous sessions (`is_anonymous`), and service-role or anon tokens presented as user
    tokens.
* Failure gives `401` with `WWW-Authenticate: Bearer error="invalid_token"`; tokens are never logged.
* Token revocation: JWTs are valid until `exp` (Supabase default 1 h). For immediate lock-out,
  `principal.py` re-reads `aura_user_access` (cached ≤ 60 s). Deleting a user's access row removes all
  data access within that window.

## 5. Authorization: role-based and dataset-scoped

**Source of truth:** `aura_user_access` (`app_role`, `allowed_source_datasets`,
`can_view_reviewed_incidents`), never JWT `user_metadata`, which users can edit. The row is read once
per request (cached) and turned into `AccessContext.user(...)`, the same object every service already
enforces.

| Capability | analyst | senior_analyst | auditor | admin |
|---|---|---|---|---|
| Dashboard, employees, risk, detections (allowed datasets) | ✓ | ✓ | – | ✓ |
| Alerts: read; change status | ✓ | ✓ | – | ✓ |
| Submit own feedback (analyst_id = own uid) | ✓ | ✓ | – | ✓ |
| Agent / consensus results | ✓ | ✓ | – | ✓ |
| On-demand investigation (timeline, ATT&CK, NIST) | ✓ | ✓ | – | ✓ |
| Resolve raw evidence reference | – | ✓ | – | ✓ |
| Cross-employee semantic / reviewed incidents | – | if granted | – | if granted |
| Read audit logs | – | – | ✓ | ✓ |
| Manage user access; publish new scoring config | – | – | – | ✓ (config: new immutable version only) |

These rules match `InvestigationService` (`TIMELINE_ROLES`, `EVIDENCE_ROLES`), the 003–006 RLS policies
(`alerts_update_status`, `feedback_insert_own`, `audit_select_auditors`, `rsc_insert_admin`,
`ra_select`, `it_select`, …) and `aura_user_access` constraints.

* **Dataset scope:** every query filters by employees whose `source_dataset` is in the caller's list.
  Requests for an employee outside it return `404`, not `403`, so the API does not reveal whether the
  employee exists.
* **Object-level checks:** an alert, assessment or timeline id is resolved to its employee, and the
  employee to its dataset, before anything is returned.
* **Service path:** endpoints that must use the service client call `require_role` and
  `ctx.can_access_dataset` first, then write a DB audit row naming the human actor
  (`service_role:api:<uid>`).

## 6. Endpoints (prefix `/api/v1`)

All list endpoints share paging, sorting and filtering (§8). Response bodies carry `versions`
(feature extraction, model, threshold, scoring, agent, timeline) and a `disclaimer` where the content is
an assessment.

| Area | Method and path | Backing service / table | Notes |
|---|---|---|---|
| Health | `GET /health/live`, `GET /health/ready` | process; DB ping; models loaded | no auth; readiness hides details |
| Me | `GET /me` | `aura_user_access` | role, datasets, permissions |
| Dashboard | `GET /dashboard/summary` | `risk_assessments`, `alerts`, `detection_results` | counts by band, completeness, alert status, source; date range |
| | `GET /dashboard/trends` | same | daily counts per band; accumulated-risk distribution |
| Employees | `GET /employees` | `employees` + latest assessment | filter dataset/department/role/band |
| | `GET /employees/{id}` | `employees`, `behavioral_baselines` | profile, data completeness, baseline windows |
| | `GET /employees/{id}/activity` | `daily_activity_features` | 15 features + email/file evidence; date range |
| | `GET /employees/{id}/baseline?date=` | `StatisticalMemory` / stored baselines | strictly earlier history only |
| Risk | `GET /employees/{id}/risk-history` | `risk_assessments` | daily, accumulated, band, basis, status per day |
| | `GET /risk-assessments/{id}` | `risk_assessments` (+ detection) | contributions, corroboration, coverage, warnings; XGBoost score and 0.9271 threshold shown separately |
| | `GET /detections/{id}` | `detection_results` | XGBoost score, IF (experimental), SHAP |
| Alerts | `GET /alerts` | `alerts` (+ assessment) | filter status/source/band/employee/date |
| | `GET /alerts/{id}` | `alerts`, assessment, agents, feedback | full review bundle |
| | `PATCH /alerts/{id}/status` | user client → RLS `alerts_update_status`; DB trigger audits | allowed transitions (§7); `If-Match` ETag |
| Feedback | `GET /alerts/{id}/feedback` | `analyst_feedback` | |
| | `POST /alerts/{id}/feedback` | user client → RLS `feedback_insert_own` | `analyst_id` set from the token, never the body |
| Agents | `GET /risk-assessments/{id}/agents` | `agent_results` | 4 agent findings + consensus v1.1 |
| | `POST /risk-assessments/{id}/agents/narrative` | `LLMRouter` | template unless external calls are authorised; never changes findings |
| Investigations | `POST /investigations` | `InvestigationService.investigate` | body: employee, date, mode, before/after (≤ 30-day span); `202` + job id if slow |
| | `GET /investigations/{timeline_id}` | stored row, or rebuilt on demand | |
| | `POST /investigations/{timeline_id}/persist` | `SupabaseTimelineStore` | analyst+ only; insert-if-absent; immutable |
| | `GET /investigations/{timeline_id}/evidence/{ref}` | `InvestigationService.resolve_evidence` | senior_analyst/admin; locally audited |
| Frameworks | `GET /investigations/{timeline_id}/attack-mappings` | `attack_mappings` / mapper | status, strength, phase, required-but-unobserved |
| | `GET /investigations/{timeline_id}/recommendations` | `security_recommendations` / recommender | |
| | `GET /frameworks/attack/{technique_id}`, `GET /frameworks/nist/{control_id}` | local pinned KBs | versions and official URLs |
| Audit | `GET /audit-logs` | `audit_logs` (RLS auditors) | auditor/admin only; read-only |
| Admin | `GET/PUT /admin/users/{uid}/access` | `aura_user_access` (audited by trigger) | admin only; cannot grant itself new roles |

**Not exposed:** endpoints that rescore, retrain, change thresholds, edit or delete assessments, agent
results, timelines or audit logs, or bulk-export raw CERT data.

## 7. Alert workflow and concurrency

* Statuses come from the existing constraint; the transition table is a proposal: `open → under_review → {closed_benign, closed_policy_violation,
  escalated, dismissed}`; `escalated → under_review` allowed. The API enforces the transition table and
  the DB trigger audits each change.
* `closed_policy_violation` is a *review outcome about activity*, never a disciplinary decision. The UI
  copy and the OpenAPI description say so.
* Optimistic concurrency: `GET` returns an `ETag` (alert `updated_at`). `PATCH` needs `If-Match`; a
  mismatch gives `412`. This prevents two analysts overwriting each other.
* Feedback requires the alert to be visible to the caller; `review_notes` ≤ 4,000 characters. Notes are
  stored, never embedded or sent to an LLM.

## 8. Pagination, filtering and sorting

* Lists: `limit` (default 50, max 200) with cursor paging (`cursor` = opaque base64 of the last sort key
  + id) for large tables such as `risk_assessments` and `audit_logs`. Offset paging only for small lists.
* Filters and sort fields are **whitelisted per endpoint**: for example `GET /alerts` accepts
  `status`, `source`, `band`, `employee_id`, `date_from`, `date_to`, `sort=created_at|risk_score|-…`.
  Unknown parameters give `422`.
* Responses: `{"items": [...], "next_cursor": "...", "limit": 50}`. No total count by default; optional
  `count=estimated`.

## 9. Errors and validation

* RFC 9457 `application/problem+json`: `type`, `title`, `status`, `detail`, `instance`, `request_id`,
  and an `errors` list for validation.
* Mapping: 400 malformed, 401 unauthenticated, 403 role not permitted, 404 not found *or* outside the
  caller's datasets, 409 conflict (unique key, immutable row), 412 ETag mismatch, 413 body too large,
  422 validation, 429 limit, 503 dependency down. 500 never carries stack traces, SQL or keys.
* Pydantic v2 models with `extra="forbid"`; ids as UUID; employee codes `^[A-Z]{3}\d{4}$`; dates ISO;
  investigation span ≤ 30 days; enumerations for statuses and modes. Database errors are translated by
  SQLSTATE (23505→409, 23503/23514→422, 42501→403).

## 10. Audit logging

| Event | Where |
|---|---|
| Alert status change, feedback, access-permission change, config insert | existing DB triggers (no API code needed) |
| Investigation built / evidence resolved / denied | existing local hash-chained log (`InvestigationService`) |
| Service-path writes on behalf of a user (persist timeline, narrative) | DB `audit_logs` row naming `service_role:api:<uid>` |
| Denied API requests (403/404-for-scope) | structured app log plus a sampled DB audit row |

Request logs hold method, route template, status, latency, request id and user id. They never hold
bodies, tokens or query strings that contain notes.

## 11. Concurrency limits, timeouts and caching

* **CPU-bound work** (investigation builds, about 0.3–0.8 s; agent re-runs) runs in a bounded thread
  pool, size 2 on this laptop, behind a semaphore. Over capacity gives `429` with `Retry-After`.
  Per-user limit of 1 concurrent investigation and 30 per minute.
* **Timeouts:** 10 s per request (investigations: `202` plus polling past 5 s); 5 s for DB calls; the
  LLM router keeps its own deadline.
* **Caching:** JWKS (TTL); principal (≤ 60 s); investigation LRU (existing, authorization checked first);
  dashboard aggregates (≤ 60 s, keyed by the caller's dataset set). Nothing user-specific is cached
  without the user and dataset in the key. No HTTP caching of authenticated responses
  (`Cache-Control: no-store`).
* **Workers:** a single uvicorn worker by default, because models are in memory (about 0.8 GB). More
  workers multiply RAM.

## 12. Security hardening

* CORS: explicit origin list (the React dev and prod origins), credentials off (bearer tokens), no `*`.
* Security headers: `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy` for docs.
  HTTPS terminated in front for any deployment.
* Body size limit of 64 KB; JSON only.
* OpenAPI docs (`/docs`, `/openapi.json`) enabled in development; behind admin auth or disabled in
  production.
* Secrets only from `.env` / the environment through `backend.core.config`. Settings objects mask
  secrets in `repr`. A startup check refuses to start if `AURA_EXTERNAL_LLM_ALLOWED=true` without an
  explicit institutional-approval flag.

## 13. OpenAPI documentation

* Generated by FastAPI from the Pydantic schemas. Tags per area; examples taken from the synthetic test
  fixtures (never CERT records).
* Every assessment schema documents: "review priority, not a probability of malicious intent"; ATT&CK
  `candidate_mapping` means "behavioural context, not a finding of technique use".
* `openapi.json` is committed per version and used to generate the TypeScript client (§15).

## 14. Testing

| Layer | What | How |
|---|---|---|
| Unit | JWT verification (expired, wrong aud/iss, alg none/HS256, unknown kid, tampered), principal mapping, pagination parsing, error mapping, transition table | locally generated ES256 keys and an in-memory JWKS |
| Authorization (local) | role × endpoint matrix; dataset scope returns 404; object-level checks; feedback impersonation refused; auditor cannot read data; analyst cannot resolve evidence | `TestClient` + `LocalRepository` + simulated principals |
| Contract | response models match `openapi.json`; disclaimers and versions present; no secret or raw identifier fields | schema snapshot tests |
| Integration (CERT, offline) | alert bundle, risk history, investigation endpoints on the 16-employee subset | local store; zero network |
| Integration (live Supabase) | the same endpoints against the live project with the service client | marked `supabase_live` |
| Identity-based (live) | the 11 deferred tests, run as real analyst / senior / auditor / outsider sessions through the API | **stay DEFERRED** until Supabase Auth test accounts exist |
| Invariance | risk assessments, agent results, alerts and model hashes unchanged after the API suite | `live_invariance_check.py` |
| Performance | p50/p95 per endpoint; investigation under concurrency 2; memory | local benchmark |

## 15. React integration contracts

* **Auth:** `@supabase/supabase-js` with the publishable key for sign-in only. The access token goes in
  `Authorization`; the client refreshes it. The service-role key is never in the bundle (a CI check greps
  the built assets).
* **Typed client:** generated from `openapi.json` (for example `openapi-typescript`), so frontend types
  match the Pydantic models.
* **Display rules the API makes explicit:**
  * `assessment_status` `incomplete` / `not_assessed` is never shown as low (a band is null when not
    assessed);
  * XGBoost score, IF score, UEBA deviations, semantic similarity and risk score are shown separately;
  * post-assessment context (`phase=after`) is visually separated from detection-time evidence;
  * every assessment view shows its disclaimer and versions.
* **Errors:** problem+json `title` / `detail` shown as they are; `request_id` shown for support.
* **Pages (Phase 10, not this phase):** dashboard, alert queue, alert review (agents, consensus, risk
  breakdown, feedback), employee profile and history, investigation timeline with ATT&CK/NIST panels,
  audit (auditor), admin access.

## 16. Delivery order (after approval)

1. Install and verify the pinned packages; record versions.
2. Security core: JWT, principal, dependencies, errors, request id, limits; unit and authorization
   tests.
3. Read endpoints: me, dashboard, employees, risk, detections, agents, frameworks.
4. Alert workflow and feedback (user-JWT client, RLS), with ETag concurrency.
5. Investigation endpoints (on-demand, bounded pool, optional persist).
6. Audit and admin endpoints.
7. OpenAPI snapshot, contract tests, offline CERT integration tests, live Supabase tests, invariance
   check, performance report.

## 17. Decisions needed from you

1. **Approve this architecture** and the installation of `fastapi` and `uvicorn` (pinned, hash-verified).
2. **Read path:** user-JWT Supabase client with RLS for reads (recommended; needs real Auth users to
   exercise live) *or* service client plus `AccessContext` only. I recommend the first, with the second
   as the tested fallback until Auth test accounts exist.
3. **Alert status rule:** may any analyst change any visible alert, or only the alert's assignee?
   An `assigned_to` column would need a new migration (008).
4. **Auth test accounts:** create them when you are ready, so the 11 deferred tests can run through the
   API.

Stopping here for architecture approval. FastAPI and React work has not started.
