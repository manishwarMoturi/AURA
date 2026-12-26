# Frontend integration contract: AURA API v1 for the React app

For the developers who will build the React frontend (not started). The full schema is in
`reports/phase9_openapi.json`; generate a typed client from it rather than hand-writing types. Endpoint
summaries are in `reports/phase9_api_catalog.md`.

## 1. Sign-in and tokens

1. Sign in with **Supabase Auth** in the browser using `@supabase/supabase-js` and the **publishable key**
   (`VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`). The **secret key must never be in the frontend**,
   its build, or its environment files.
2. Send the session's access token to the AURA API on every call:
   `Authorization: Bearer <session.access_token>`.
3. Let supabase-js refresh tokens (`autoRefreshToken: true`). On a 401 with `code: "invalid_token"`, refresh
   the session once and retry; if it fails again, sign the user out.
4. Do not call Supabase tables directly from the UI. Data goes through the API, which adds dataset scoping,
   the alert workflow and audit attribution. (RLS would still apply, but the API is the supported path.)

Base URL: `VITE_AURA_API_URL` (development: `http://127.0.0.1:8000/api/v1`). The API allows browser
origins listed in `AURA_CORS_ORIGINS` (default `http://localhost:5173`, `http://127.0.0.1:5173`).
Requests use bearer tokens, not cookies, so do not set `credentials: "include"`.

## 2. After sign-in: `GET /me`

```json
{ "user_id": "…", "role": "analyst", "datasets": ["cert_r4.2"],
  "can_view_reviewed_incidents": false,
  "permissions": ["read_data", "review_alerts", "submit_feedback", "run_investigations",
                  "persist_investigations"],
  "permission_cache_ttl_sec": 30 }
```

Permission names: `read_data`, `review_alerts`, `reopen_alerts`, `submit_feedback`, `run_investigations`,
`persist_investigations`, `resolve_evidence`, `read_audit_logs`, `manage_user_access`. Show or hide screens
and buttons from `permissions`, but treat that as convenience only: the API
enforces every rule again. A 403 `not_authorised` means the account exists in Supabase Auth but has no
AURA access row. Show "no access, contact an administrator", not an error page.

## 3. Errors

Every error body is `application/problem+json`:

```json
{ "type": "about:blank", "title": "Precondition failed", "status": 412, "code": "etag_mismatch",
  "detail": "The alert changed since you read it.", "request_id": "3f2c…" }
```

Branch on `status` and `code`, never on `detail` text. Show `request_id` in error toasts so support can
find the server log line. Handling:

| Status | UI behaviour |
|---|---|
| 401 | refresh token once, then sign out |
| 403 | "You don't have permission for this." |
| 404 | "Not found". Also returned for objects in datasets the user cannot see, so don't suggest they exist |
| 409 | show `detail` (e.g. a transition that isn't allowed) and reload the object |
| 412 | "Someone else updated this alert" or "the evidence changed". Reload, show the new state, let the user decide again |
| 422 | field errors from the validation detail; `invalid_cursor` means restart paging from the first page |
| 428 | programming error: the client forgot `If-Match` |
| 429 | wait `Retry-After` seconds; for investigations show "busy, try again shortly" |
| 503 / 504 | "Service temporarily unavailable" / "Investigation took too long; try a shorter window" |

## 4. Lists and paging

List endpoints return:

```json
{ "items": [ … ], "next_cursor": "eyJ…", "limit": 50 }
```

- Pass `next_cursor` back as `cursor` to get the next page; `null` means the last page. Cursors are opaque,
  tied to the sort and filters, and expire when the server restarts (422 `invalid_cursor`: start again).
- `limit` is 1–200 (default 50). `sort` takes a whitelisted field, with `-` for descending.
- Paging is keyset-based with an id tie-breaker: no duplicates or gaps while paging, even with equal sort values.

## 5. Showing risk correctly (required)

- **Missing is not low.** `risk_band: null` must be shown as "No band (incomplete)" or "Not assessed", using
  the `assessment_status` field. Never colour it as low and never sort it with low.
- Show `daily_score` and `accumulated_score` separately, with `band_basis` (`risk_v1.0` bands on the
  accumulated score).
- Show the `disclaimer` from risk, detection and investigation responses next to scores: a risk score
  prioritises human review; it is **not a probability of malicious intent** and not a decision about a person.
- The XGBoost score is a model score compared with the stored threshold (`threshold_value`), not a
  probability. Show the Isolation Forest score as "experimental".
- Show `compatibility_warnings` on activity views: three HTTP features are imperfectly mapped.
- The UI must offer **no** automatic action against an employee (no disable, block or discipline buttons).

## 6. Alert review flow (superseded in Phase 9b)

This section is **replaced by `phase9b_frontend_contract.md`**. In short: `PATCH /alerts/{id}/status` now
accepts only `open` / `under_review` (reopening needs senior + rationale); closing, escalating and dismissing
are structured decisions (`POST /alerts/{id}/decisions`, with independent confirmation for consequential
outcomes); `POST /alerts/{id}/feedback` returns 410. All of it requires migration 009 (503 until deployed).

## 7. Investigations

- `POST /investigations` runs synchronously (typically 0.4–1.5 s; up to the 10 s deadline). Disable the
  button while it runs. One investigation per user at a time; a second gets 429 `investigation_in_progress`.
- `mode: "detection_time"` shows only what was known by the assessed day. `mode: "retrospective"` adds up to
  `days_after` later days. Timeline items, patterns and mappings carry `phase` (`before` / `assessed_day` /
  `after`) and `post_assessment_context`; anything with `post_assessment_context: true` must be **labelled
  visibly** ("after the assessment, context only"). `post_assessment_items` gives the count.
- ATT&CK results are `candidate_mapping` or `context_only` with qualitative `evidence_strength`, plus
  `observed_behavior`, `required_unobserved` and `limitations`. Show those fields, and the
  `disclaimer`, with every mapping. Never present a candidate mapping as a confirmed technique.
- NIST recommendations are organisational actions (policy, logging, triage), not actions against a person.
- To save an investigation, call `POST /investigations/persist`. Repeating it is safe. If
  `complete: false`, offer "retry save".
- Raw evidence lookup (`POST /investigations/evidence`) is for senior analysts and admins; hide it for other roles.

## 8. Dashboard

`GET /dashboard/summary` returns separate counts. Label them exactly; don't merge them:

- employees; feature days; **assessed** days; **unassessed** days;
- risk bands (low, medium, high, critical, **no_band**); assessment status (complete, incomplete, not_assessed);
- ML flags (XGBoost above threshold); unique alerts; alerts by source (`xgboost_threshold` = ML alert,
  `risk_engine` = adaptive-risk review alert) and by status.

`definitions` holds one-sentence explanations for tooltips. `versions` gives the model, threshold and
scoring versions to show in a footer. `cached: true` means data up to 60 s old.

## 9. Not available in v1

Real-time push or WebSockets, exports, scoring or threshold changes, model management, and any LLM-generated
text from external providers (narratives are deterministic templates; external LLM calls are disabled).
