# Frontend contract: Phase 9b human review workflow

**Readers:** the React developers who will build the review screens in Phase 10. Nothing in Phase 10 has started.

**Where this fits:** this adds to `frontend_integration_contract.md` (sign-in, errors, paging and risk display rules still apply) and **replaces its section 6**.

**Specification:** `reports/phase9b_openapi.json`.

**Availability:** every route here needs migration 009. Until it is deployed, the routes answer 503 `schema_not_ready` with `Retry-After: 60`. Show "Review features are not available yet", and do not fall back to anything.

## 1. Words the UI must keep apart

| Term | What it means | Where it comes from |
|---|---|---|
| Alert status | Workflow position: `open`, `under_review`, `escalated`, `closed_benign`, `closed_policy_violation`, `dismissed` | `alert.status` |
| Decision outcome | The analyst's judgement of the activity: `true_positive`, `false_positive`, `benign_explained`, `needs_more_information` | `decision.outcome` |
| Decision state | Where the decision is in its life: `effective`, `pending_confirmation`, `confirmed`, `rejected`, `disputed`, `resolved`, `superseded`, `withdrawn`, `suspended`, `stale` | `decision.state` |
| In force | True only for `effective`, `confirmed`, `resolved` | `decision.in_force` |

- **Pending is not decided.** A `pending_confirmation` or `disputed` decision must never be shown as completed or as the alert's outcome. Label it "Awaiting independent confirmation" or "In disagreement".
- **Not about the person.** A decision is about reviewed activity, not about a person. Show `DECISION_DISCLAIMER`, the `disclaimer` field on decision responses, next to outcomes.

## 2. Status changes: `PATCH /alerts/{id}/status`

- **Allowed targets:** only `open` and `under_review`. The alert's `allowed_transitions` lists what the user may pick.
- **Request:** send `If-Match: <alert ETag>` with the body `{"status": "under_review"}`.
- **Reopening a closed or escalated alert:** senior analyst or admin only, and `rationale` (20–4,000 characters) is required. Reopening **suspends** the decision in force; the UI should warn "the current decision will stop counting".
- **Closing, escalating or dismissing:** the endpoint answers 409 `structured_decision_required`, with `decision_targets`. Open the decision form instead (§3).
- `POST /alerts/{id}/feedback` is retired and returns 410 `use_structured_decisions`. `GET /alerts/{id}/feedback` still lists the feedback rows written by decisions.

## 3. Submitting a decision: `POST /alerts/{id}/decisions`

**Headers.** Send `If-Match: <alert ETag>`, and optionally `Idempotency-Key: <8–80 chars [A-Za-z0-9_.:-]>`. Generate one key per form submission and reuse it on retry.

**Body.**

```json
{ "outcome": "false_positive", "reason_code": "expected_job_duty", "target_status": "closed_benign",
  "rationale": "Copies match the documented nightly backup duty (ticket 123).",
  "evidence_refs": [{"type": "risk_assessment", "id": "…"}, {"type": "detection", "id": "…"}],
  "supersedes": null }
```

**Field rules.**
- `reason_code` must belong to the outcome. The lists are in OpenAPI (`DecisionIn`) and in `backend/services/feedback/policy.py`. Build the dropdown from the outcome.
- `target_status` must suit the outcome. For a valid combination, take the alert's `decision_targets` filtered by the outcome:

| Outcome | Allowed targets | Kind |
|---|---|---|
| false_positive, benign_explained | none, `closed_benign`, `dismissed` | routine (takes effect immediately) |
| needs_more_information | none | routine |
| needs_more_information | `escalated` | two-person |
| true_positive | `escalated`, `closed_policy_violation` | two-person |

- `rationale`: 20–4,000 characters. It is required for every decision.
- `evidence_refs`: up to 50 references, each `{type, id}`.
  - **Types:** `risk_assessment`, `detection`, `daily_features`, `agent_result`, `investigation_timeline`, `attack_mapping`, `security_recommendation`.
  - **Two-person decisions:** need at least 2 *distinct* references, including detection-time core evidence (`risk_assessment`, `detection` or `daily_features`). Duplicates do not count.
  - **Where the ids come from:** the alert, risk, detection, agent and investigation responses the user has already opened. Never invent ids.
- `supersedes`: the id of the user's own earlier decision on this alert, when correcting it. The correction becomes a new version and the old one is kept.

**Responses.**

| Code | Meaning | UI |
|---|---|---|
| 201 | Created. Body `{decision_id, state, content_hash, evidence_sha256, decision_kind, replayed:false, alert_status, alert_updated_at, etag}`. Store the new alert ETag. | Routine: show "Decision recorded". Two-person: show "Sent for independent confirmation". |
| 200 | Idempotent replay of the same submission (`replayed: true`) | Treat as success |
| 409 `workflow_conflict` | Same `Idempotency-Key` with different content, or a conflicting decision exists | Reload the alert and its decisions |
| 412 | The alert changed since it was read | Reload; let the user decide again |
| 422 `invalid_reason_code` / `invalid_outcome_target` / `validation_failed` / `constraint_violation` | Form or evidence problem, including too little evidence | Show field errors |
| 428 | `If-Match` missing (or neither header sent) | Programming error |
| 403 / 404 | No permission, or not visible | As in the main contract |

## 4. Independent confirmation (senior analyst or admin)

- **Queue:** `GET /review-queues/pending_confirmation`. It lists only *other people's* proposals.
- **Load:** `GET /decisions/{id}`. The `ETag` is `"<content_hash>"`. Show the proposal, its evidence references and the evidence digest.
- **Review:** `POST /decisions/{id}/reviews` with `If-Match: "<content_hash>"`.
  - Confirm: `{"verdict":"confirm","reason_code":"evidence_supports_decision","rationale":"…"}`.
  - Reject: `{"verdict":"reject","reason_code":"evidence_insufficient"|"rationale_incomplete"|"procedural_issue"|"other",...}`.
  - Disagree: `{"verdict":"disagree","reason_code":<valid for the alternative outcome>,"alternative_outcome":…,"alternative_target":…,"rationale":…}`.

**Responses.**

| Code | Meaning |
|---|---|
| 201 | Recorded. `decision_state` is `confirmed`, `rejected` or `disputed`; a disagreement returns `disagreement_id`. |
| 403 `self_review_forbidden` | Reviewing one's own proposal. Hide the buttons when `proposed_by == me.user_id`. |
| 409 | Already reviewed, or superseded. Reload. |
| 412 | The proposal was edited (new hash), or **its evidence changed after it was proposed**. Show "Evidence changed. A fresh review is needed." |

## 5. Stale, withdrawn, urgent

- `POST /decisions/{id}/void-stale` `{"rationale"}`
  - **Who:** the proposer, a senior analyst or an admin.
  - **When:** only if the evidence really changed; otherwise 409.
  - **Effect:** the decision becomes `stale` and the user can submit a fresh one.
- `POST /decisions/{id}/withdraw` `{"rationale"}`: the proposer withdraws a pending decision. Disputed decisions cannot be withdrawn (409).
- `POST /alerts/{id}/urgent-review` `{"rationale"}` (≤ 2,000 characters): asks seniors to look soon. It changes nothing else, and investigation continues while confirmation is pending.

## 6. Disagreements (third independent senior or admin)

- **Queue:** `GET /review-queues/disagreements`. It excludes disagreements the user is part of.
- **Load:** `GET /disagreements/{id}` shows both positions with their rationales. Show them side by side, neutrally.
- **Resolve:** `POST /disagreements/{id}/resolution` with `{final_outcome, final_target, reason_code, rationale}`.
  - The proposer and the disagreeing reviewer get 403 `resolver_not_independent`.
  - If evidence changed: 412. Offer "void as stale".
- **No eligible person:** the disagreement stays open. The UI must not offer any automatic or AI resolution.

## 7. Queues and history

`GET /review-queues/{queue}` returns `{items, next_cursor, limit, definition}`.

| Queue | Who | Content |
|---|---|---|
| `open_alerts` | analyst, senior, admin | Open, under-review and escalated alerts in the user's datasets |
| `my_decisions` | analyst, senior, admin | The user's own decisions needing attention: pending, disputed, rejected, stale |
| `pending_confirmation` | senior, admin | Others' proposals awaiting confirmation |
| `disagreements` | senior, admin | Open disagreements the user is not part of |
| `decided` | analyst, senior, admin | Decisions in force |
| `actions_proposed` | analyst, senior, admin | Advisory actions awaiting approval |
| `actions_pending_approval` | senior, admin | Others' proposed actions |

- **No assignment.** There is no per-analyst assignment in this phase. Any authorised analyst may review any alert in their datasets.
- **History.** `GET /alerts/{id}/history` returns every decision, review, event, status change and urgent request in time order. It is read-only; nothing is ever edited.
- **Lists.** `GET /decisions?state=…` and `GET /disagreements?status=…` are paged lists.

## 8. Advisory actions (NIST-linked; never executed by AURA)

- **Templates:** `GET /action-templates` lists the 10 allow-listed organisational actions, each with a category and its linked NIST recommendation ids.
- **Propose:** `POST /alerts/{id}/actions` with `{"template_id": "...", "recommendation_row_id": <id of a security_recommendation row from THIS alert's investigation, optional>, "notes": "…"}`.
  - Free-text notes that describe enforcement against a person are refused (422).
  - So is a recommendation from another alert (422).
- **Decide:** `POST /actions/{id}/decision` with `{expected_status, new_status, rationale}`. A stale `expected_status` returns 412.

| Transition | Who |
|---|---|
| proposed → approved / rejected | Senior analyst or admin, not the proposer |
| approved → completed | The proposer or a senior analyst |
| proposed → cancelled | The proposer (while proposed) or a senior analyst |
| approved → cancelled | A senior analyst |

- **Completion label:** `completed` always carries `verification_status: "reported_not_verified"`. Show "Reported complete (not independently verified)".
- **No enforcement buttons.** The UI must not offer buttons that suspend, block, disable or discipline anyone. AURA executes no action.

## 9. Similar reviewed incidents

`GET /alerts/{id}/similar-reviewed?scope=same_employee|cross_employee&k=1..20&include_later_context=false`

- **Default view.** Shows the detection-time view: only reviews that were in force before the alert's activity day.
- **Later context.** With `include_later_context=true`, items reviewed later carry `is_later_context: true`. Label them "Reviewed after this alert's day (context only)".
- **Cross-employee.** `scope=cross_employee` requires `can_view_reviewed_incidents`, otherwise 403. `source_user_id` is `null` unless the caller holds that permission.
- **Display.** Show `similarity` as "semantic similarity". It is **not** a risk score and never changes one. Show the `limitations` list.

## 10. Feedback analytics and candidates

- **Analytics.** `GET /feedback/analytics`, structure described in `feedback_analytics_report.md`.
  - Rates come as `{value, numerator, denominator}`. `value: null` with `no_data: true` must show as "No data", never "0%".
  - Never present confirmation or agreement rates as accuracy.
  - Never show per-person scores.
- **Candidates.** `GET /candidates` and `GET /candidates/{version}` are read-only for analyst, senior, admin and auditor. The detail `ETag` is the configuration SHA-256.
  - `POST /candidates/{version}/reviews` is admin only, with `If-Match: "<config_sha256>"` and `{"decision": "approve_for_release_consideration"|"reject", "rationale"}`.
  - Simulated candidates cannot be approved (422).
  - There is **no** activation or publication endpoint; risk_v1.0 stays in force.

## 11. Auditor

The auditor can read every list, history, analytics and candidate endpoint for their datasets. Every write returns 403, so hide all action buttons for the `auditor` role.
