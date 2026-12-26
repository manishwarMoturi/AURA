# Phase 9 API catalogue: AURA `/api/v1`

API version `phase9_api_v1.0`. Machine-readable contract: `reports/phase9_openapi.json` (OpenAPI 3.1,
28 paths, 30 operations). Every operation except the two health checks needs
`Authorization: Bearer <Supabase access token>`.

Roles: **A** analyst, **S** senior_analyst, **U** auditor, **D** admin. "Scoped" means results are limited to
the caller's allowed datasets, and objects in other datasets return 404. "Fresh" means the caller's
permissions are re-read from the database for this request instead of using the 30 s cache.

Every error is `application/problem+json` (RFC 9457) with `type`, `title`, `status`, `code`, `detail`
and `request_id`. Every common status code can appear on any route: 401 (token), 403 (role), 422
(validation) and 429 (rate limit).

## Health and identity

| Method | Path | Roles | Notes |
|---|---|---|---|
| GET | `/health/live` | none | process is up |
| GET | `/health/ready` | none | services loaded; no internal detail |
| GET | `/me` | A S U D | user id, role, datasets, `permissions` list the UI can use to show or hide actions |

## Dashboard

| Method | Path | Roles | Query | Notes |
|---|---|---|---|---|
| GET | `/dashboard/summary` | A S D, scoped | `date_from`, `date_to` | Separate counts: employees, feature days, assessed days, **unassessed days**, assessment status (complete / incomplete / not_assessed), risk bands incl. **`no_band`**, detections, ML flags, unique alerts, alerts by source (`xgboost_threshold` / `risk_engine`) and status. Includes stored model threshold and scoring version, and the definition of each figure. 60 s cache keyed by dataset scope and dates (`cached: true/false`) |
| GET | `/dashboard/trends` | A S D, scoped | `date_from`*, `date_to`* (≤ 92 days) | per-day assessed, band and alert counts |

## Employees and behaviour

| Method | Path | Roles | Query | Notes |
|---|---|---|---|---|
| GET | `/employees` | A S D, scoped | `limit` (1–200, default 50), `cursor`, `sort` (`source_user_id` / `department` / `created_at`, `-` for descending), `department`, `role`, `source_dataset` | keyset paging with `id` as tie-breaker; each row has `latest_risk` (see below) |
| GET | `/employees/{employee_id}` | A S D, scoped | | directory fields only (no raw LDAP snapshot) |
| GET | `/employees/{employee_id}/activity` | A S D, scoped | `date_from`*, `date_to`* (≤ 93 days) | 15 model features + email and file evidence + completeness. Always carries the warning about the 3 imperfectly mapped HTTP features |
| GET | `/employees/{employee_id}/baselines` | A S D, scoped | `baseline_date`* | 7/14/30/90-day windows built only from earlier days |
| GET | `/employees/{employee_id}/risk-history` | A S D, scoped | `limit`, `cursor`, `sort` (`activity_date`), `date_from`, `date_to` | daily + accumulated score, band (may be null), status, versions |

**Latest risk** is the assessment with the greatest `activity_date` for the current scoring version
(`risk_v1.0`). If it has no band (incomplete or not assessed), `risk_band` is `null` and `assessment_status` says why. It
is **never shown as low**. Employees without any assessment have `latest_risk: null`.

## Risk, detections and agents

| Method | Path | Roles | Notes |
|---|---|---|---|
| GET | `/risk-assessments/{assessment_id}` | A S D, scoped | daily and accumulated score, band and `band_basis`, coverage, contribution breakdown, corroboration, warnings, all versions, disclaimer |
| GET | `/detections/{detection_id}` | A S D, scoped | XGBoost score and classification, the stored threshold, Isolation Forest score (experimental), SHAP, UEBA deviations, warnings |
| GET | `/risk-assessments/{assessment_id}/agents` | A S D, scoped | four deterministic agent findings + consensus (v1.1). Narratives are deterministic templates; no external LLM was used |

## Alerts and feedback

| Method | Path | Roles | Notes |
|---|---|---|---|
| GET | `/alerts` | A S D, scoped | `limit`, `cursor`, `sort` (`created_at` / `updated_at` / `risk_score`), `status`, `source`, `employee_id` |
| GET | `/alerts/{alert_id}` | A S D, scoped | returns an `ETag` header and `allowed_transitions` for the caller's role |
| PATCH | `/alerts/{alert_id}/status` | A S D, scoped, fresh | body `{"status": …}`; **`If-Match: <ETag>` required** (428 without it). 412 when the alert changed since it was read; 409 for a transition that isn't allowed. A single atomic compare-and-set; returns the new ETag |
| GET | `/alerts/{alert_id}/feedback` | A S D, scoped | review history |
| POST | `/alerts/{alert_id}/feedback` | A S D, scoped, fresh | body `{"review_outcome", "review_notes"}`. `analyst_id` comes from the verified token and is refused in the body. 201 |

Allowed transitions: open → under_review, dismissed · under_review → open, escalated, closed_benign,
closed_policy_violation, dismissed · escalated → under_review, closed_benign, closed_policy_violation ·
closed_benign / closed_policy_violation / dismissed → under_review (**S, D only**).

## Investigations (Phase 8 services)

| Method | Path | Roles | Notes |
|---|---|---|---|
| POST | `/investigations` | A S D, scoped | body `{employee_code, activity_date, mode: detection_time / retrospective, days_before 0–29, days_after 0–29, item_limit ≤ 5000}`; total window ≤ 30 days. Synchronous; 2 concurrent workers, 1 per user, 10 s deadline (504). 429 `investigation_capacity` / `investigation_in_progress` when busy. Returns timeline, patterns, ATT&CK candidate mappings and NIST recommendations; `detection_time` never includes later evidence, and `retrospective` marks it `post_assessment_context: true` |
| POST | `/investigations/persist` | A S D, scoped, fresh | same body; idempotent (same versions + window = same identity, nothing duplicated). Reports `complete` and expected vs stored counts; a partially saved bundle is reported incomplete and repaired by calling again. 409 `no_assessment` when the day has no stored assessment |
| GET | `/investigations/{timeline_id}` | A S D, scoped | stored timeline + counts + `complete` |
| GET | `/investigations/{timeline_id}/attack-mappings` | A S D, scoped | candidate / context-only mappings with evidence and limitations |
| GET | `/investigations/{timeline_id}/recommendations` | A S D, scoped | NIST SP 800-53 r5 / CSF 2.0 / SP 800-61 r3 organisational recommendations |
| POST | `/investigations/evidence` | S D, scoped, fresh | body `{employee_code, timeline_key, ref}`: resolves one event reference from that investigation against the **local** event index. Refs not in that investigation return 403 `evidence_not_resolvable` |

## Frameworks, audit and administration

| Method | Path | Roles | Notes |
|---|---|---|---|
| GET | `/frameworks/attack/{technique_id}` | A S U D | from the pinned ATT&CK v20.1 bundle |
| GET | `/frameworks/nist/{entry_id}` | A S U D | from the curated NIST knowledge base `nist_kb_v1.0` |
| GET | `/audit-logs` | U D | `limit`, `cursor`, `sort` (`created_at` / `id`), `resource_type`, `action`; the `details` column is never returned |
| GET | `/admin/users` | D, fresh | all access rows |
| PUT | `/admin/users/{user_id}/access` | D, fresh | body `{role, datasets, can_view_reviewed_incidents}`. No self-modification; unknown dataset 422; the cross-employee grant needs S or D; auditors get no datasets; the last admin is protected (409) |
| DELETE | `/admin/users/{user_id}/access` | D, fresh | same guards; 204 |

Not exposed on purpose: scoring-configuration changes, threshold changes, model operations, bulk exports,
raw log access, and any external LLM call.

## Error codes (`code` field)

| HTTP | Codes |
|---|---|
| 401 | `missing_token`, `invalid_token` (with reason, e.g. expired, bad signature, wrong issuer or audience, unknown key, not a user session) |
| 403 | `not_authorised` (no access row or invalid role), `role_not_permitted`, `no_datasets`, `self_modification_forbidden`, `evidence_not_resolvable` |
| 404 | `not_found` (also for objects outside the caller's datasets) |
| 409 | `transition_not_allowed`, `status_unchanged`, `reopen_requires_senior_analyst`, `no_assessment`, `last_admin`, `timeline_identity_conflict` |
| 412 | `etag_mismatch`, `concurrent_update` |
| 413 / 415 | body too large / not JSON |
| 422 | `invalid_limit`, `invalid_sort`, `invalid_cursor`, `cursor_sort_mismatch`, `invalid_filter`, `invalid_date_range`, `window_too_large`, `unknown_dataset`, `cross_employee_requires_senior`, `auditor_has_no_datasets`, `invalid_user_id`, request-validation errors |
| 428 | `if_match_required` |
| 429 | `rate_limited`, `investigation_capacity`, `investigation_in_progress` (all with `Retry-After`) |
| 503 / 504 | database unreachable / `investigation_timeout` |
| 500 | `internal_error`, `investigation_validation_failed` (a built investigation failed its own integrity check; nothing is stored). No internal detail |
