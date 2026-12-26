# Phase 10A (revised): API integration matrix

**Sources:**
- the FastAPI routers (`backend/api/routers/*.py`, 59 operations after Phase 10A+);
- `reports/phase10a_plus_openapi.json` (regenerated; identical to the refreshed `phase9b_openapi.json`, 55 paths);
- `backend/api/schemas/models.py`.

The base path is `/api/v1`. Every call carries the user's bearer token. The browser never calls Supabase data APIs.

## 1. Existing endpoints used by each screen

| Screen / panel | Endpoint(s) | Notes |
|---|---|---|
| Shell: user chip, nav, datasets | `GET /me` | Role, datasets, permissions, permission cache TTL. Refetched on focus and every TTL. |
| Shell: readiness banner | `GET /health/ready` | If `schema_009 ≠ ok`, review features are disabled with a banner. |
| Dashboard: risk overview, summary tiles, alert sources | `GET /dashboard/summary` | employees, employee_days_with_features, assessed / unassessed, risk_bands, assessment_status, alerts_by_source, alerts_by_status, versions |
| Dashboard: risk trend (risk analytics page) | `GET /dashboard/trends` | Per-day band counts, incomplete, not_assessed |
| Dashboard: recent alerts | `GET /alerts?limit=8` (default sort `-created_at`) | Cursor pagination |
| Dashboard: behavioral bubbles, multi-agent overview | G1 `GET /dashboard/agent-findings` | One call feeds both panels (`items` and `scope_totals`) |
| Dashboard: activity trends | G2 `GET /dashboard/agent-trends?bucket=week` | Gaps listed in `periods_without_data` |
| Dashboard: human-centered security, queue button | G4 `GET /review-queues/summary` | Only queues the role may open; `count: null` + `status: unavailable` is never 0 |
| Dashboard: investigations, ATT&CK, NIST | G3 `GET /investigations?limit=4`, G5 `GET /dashboard/framework-summary` | Metadata and counts only |
| Employees list | `GET /employees` | `latest_risk` is null when there is no assessment, shown as "Not assessed" |
| Employee profile | `GET /employees/{id}`, `/activity`, `/baselines`, `/risk-history` | Tabs load lazily |
| Risk assessment detail | `GET /risk-assessments/{id}`, `GET /detections/{id}` (SHAP) | Versions shown in mono |
| Agent evidence / multi-agent graph | `GET /risk-assessments/{id}/agents` | Four agents plus consensus. React Flow nodes come from these rows. |
| Alerts list / detail | `GET /alerts`, `GET /alerts/{id}`, `/history`, `/decisions`, `/feedback` | `etag`, `allowed_transitions`, `decision_targets` |
| Alert status (open ↔ under_review) | `PATCH /alerts/{id}/status` with `If-Match` | Other targets return 409 `structured_decision_required` |
| Structured decision | `POST /alerts/{id}/decisions` with `If-Match` and `Idempotency-Key` | 412 `precondition_failed`, 428 `if_match_required`, 409 `workflow_conflict`, 422 validation |
| Independent review | `POST /decisions/{id}/reviews` | Confirm, reject or disagree, bound to `content_hash` |
| Disagreement resolution | `GET /disagreements`, `GET /disagreements/{id}`, `POST /disagreements/{id}/resolution` | A third independent reviewer |
| Withdraw / void stale | `POST /decisions/{id}/withdraw`, `POST /decisions/{id}/void-stale` | Rationale required |
| Urgent senior review | `POST /alerts/{id}/urgent-review` | No status change |
| Review queues | `GET /review-queues/{queue}` | Queues: open_alerts, my_decisions, pending_confirmation, disagreements, decided, actions_proposed, actions_pending_approval |
| Decision history | `GET /decisions`, `GET /decisions/{id}` | |
| Advisory actions | `GET /action-templates`, `GET /actions`, `GET /actions/{id}`, `POST /alerts/{id}/actions`, `POST /actions/{id}/decision` | Completion is shown as "reported, not verified" |
| Similar reviewed incidents | `GET /alerts/{id}/similar-reviewed` | Same-employee scope by default; cross-employee only with permission |
| Feedback analytics | `GET /feedback/analytics` | Rates are never shown as accuracy. "No data" is distinct from 0. |
| Candidate configurations | `GET /candidates`, `GET /candidates/{version}`, `POST /candidates/{version}/reviews` (admin) | No activation endpoint exists, and none is shown |
| Candidate evaluation | G7 `GET /candidates/{version}/evaluation` | From the stored, hashed candidate row only. The offline noise experiment CSV is **not served**; the UI's research view reads a static, labelled export in Phase 10G. |
| Investigation run | `POST /investigations` | Synchronous, at most 30 days. Detection-time or retrospective. |
| Investigation persist / evidence | `POST /investigations/persist`, `POST /investigations/evidence` | Evidence resolution requires `resolve_evidence` |
| Investigation list | G3 `GET /investigations` | Filters: employee_id, dataset, mode, date range; sort created_at or activity_date |
| Stored investigation | `GET /investigations/{id}`, `/attack-mappings`, `/recommendations` | |
| Framework lookup | `GET /frameworks/attack/{technique_id}`, `GET /frameworks/nist/{entry_id}` | |
| Audit logs | `GET /audit-logs` | auditor, admin |
| Administration | `GET /admin/users`, `PUT` / `DELETE /admin/users/{id}/access` | admin. The UI prevents self-escalation; the backend enforces it. |

## 2. Error handling contract (all screens)

The codes below are the ones the backend actually returns: `backend/api/errors.py` and the `ApiError(...)` calls, checked 2026-12-17.

| HTTP | `code` (actual) | UI behaviour |
|---|---|---|
| 401 | `missing_token`, `invalid_token` | Silent token refresh once, then the sign-in screen |
| 403 | `role_not_permitted`, `not_authorised`, `no_datasets`, `self_review_forbidden`, `resolver_not_independent`, `self_modification_forbidden`, `cross_employee_not_permitted`, `evidence_not_resolvable` | "You don't have access to this", plus a specific line for the two-person rules ("A different senior reviewer must confirm this"). Never shown as an empty list. |
| 404 | `not_found` | The not-found state. Out-of-scope objects also return 404, by design. |
| 409 | `structured_decision_required` (carries `allowed_transitions` and `decision_targets`), `transition_not_allowed`, `workflow_conflict` (AU409), `conflict`, `last_admin`, `no_assessment`, `timeline_identity_conflict` | Explains the next step, for example opening the structured decision form |
| 410 | `use_structured_decisions` (legacy feedback) | Never called by the frontend |
| 412 | `etag_mismatch` (status PATCH; returns the fresh `ETag`), `precondition_failed` (AU412: stale ETag, decision content or evidence) | Refetch, then a "This changed since you opened it" banner. The user's draft is kept. |
| 422 | `validation_failed`, `invalid_reason_code`, `invalid_outcome_target`, `invalid_alternative`, `constraint_violation`, `invalid_filter`, `invalid_sort`, `invalid_cursor`, `cursor_sort_mismatch`, `invalid_date_range`, `invalid_limit`, `window_too_large`, `unknown_template`, `invalid_idempotency_key` | Field errors through React Hook Form + Zod, which mirror the server limits |
| 428 | `if_match_required` | Treated as a client bug and logged; the user is asked to reload |
| 429 | `rate_limited`, `investigation_in_progress`, `investigation_capacity` | Retry-after messaging; the investigation button shows "one investigation at a time" |
| 503 / 504 | `schema_not_ready`; `investigation_timeout` | Review features are disabled with a banner; the investigation suggests a shorter window |

The recent-alerts panel uses `GET /alerts?limit=8`. The default sort is `-created_at`, so no `sort` parameter is needed.

## 3. Phase 10A+ endpoints (implemented)

All are GET and read-only. Each uses a per-request user-JWT client (`user_db`) so RLS applies, plus the AccessContext dataset filter. None falls back to the service role, and none requires a migration.

| # | Endpoint | Roles | Key parameters | Response model | Counting rules |
|---|---|---|---|---|---|
| G1 | `/dashboard/agent-findings` | analyst, senior_analyst, admin | date range, `domains`, `employee_id`, `bands`, `min_strength`, `limit`, `cursor` | `AgentFindings` | See `phase10_behavioral_visualization_design.md` §4 |
| G2 | `/dashboard/agent-trends` | same | `bucket`, plus the G1 filters | `AgentTrends` | Denominator = assessments; gaps are listed, not zero |
| G3 | `/investigations` | same | `employee_id`, `dataset`, `mode`, date range, `sort` (`-created_at` default, `activity_date`), `limit`, `cursor` | `InvestigationPage` | Mapping counts by status, recommendation counts by framework, `includes_post_assessment_evidence`, `stream_coverage`. No items or patterns are returned. |
| G4 | `/review-queues/summary` | same | none | `QueueSummary` | Uses the same `queue_source()` filters as `/review-queues/{queue}`, so a count equals its list. It is not cached because it depends on the caller's identity. It is registered before `/review-queues/{queue}`. |
| G5 | `/dashboard/framework-summary` | same | date range, `dataset` | `FrameworkSummary` | Unit = employee-day × technique (or recommendation). The detection-time view takes precedence; otherwise the unit counts as retrospective-only. Raw stored rows are reported separately. |
| G6 | `/me` `permissions` | all | none | `Me` | Mirrors existing rules only; see the route matrix |
| G7 | `/candidates/{version}/evaluation` | analyst, senior_analyst, admin, auditor (same as candidate detail) | none | `CandidateEvaluation` | Path-like strings are withheld; `activation: not_supported`; `noise_experiment.served: false` |

**Live results** (read-only, service key, 2026-12-17; not real-user RLS):
- **G5:** detection-time units are 2 candidate_mapping and 13 no_mapping; retrospective-only units are 1 context_only and 2 no_mapping; stored rows are 5 candidate, 1 context and 27 no_mapping.
- **NIST:** 29 employee-day units (24 detection-time and 5 retrospective-only) from 187 stored rows.
- **G7:** 0 candidates are stored live, so every version currently returns 404.

## 4. Request budget (dashboard first load)

| Group | Requests | Notes |
|---|---|---|
| Shell (every page) | `/me` (1), `/health/ready` (1) | Shared through TanStack Query; refetched on the permission TTL or focus only |
| Dashboard | `/dashboard/summary`, G1, G2, `/alerts?limit=6`, G4, G3 (`limit=4`), G5 | **7** |
| **Total first load** | **9** | No duplicates: the multi-agent panel reuses G1's `scope_totals` |

**Server side** (measured with the service key, read-only; network included):
- G1 and G2 share one cached base scan per (datasets, date range): 6 round trips, median 1.9 s cold;
- G5 takes 4 round trips, median 0.84 s;
- G4 runs one COUNT per visible queue, concurrently, plus one scope lookup.

Filter changes within the cache window reuse the cached base (G1 and G2) and refetch only the affected panels.
