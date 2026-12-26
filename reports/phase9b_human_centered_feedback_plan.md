# Phase 9b plan: human-centred alert validation and governed feedback learning

Status: **design for approval, nothing implemented.** Date: 2026-12-17.

Goal: no consequential outcome happens without an analyst's validated decision, and AURA improves from
analyst feedback, **only through versioned, evaluated, human-approved updates**, never by changing live
scores, thresholds or models on its own.

## 1. What already exists

| Capability | Where |
|---|---|
| No automatic action against anyone; scores are review priorities with disclaimers | whole system |
| Alert workflow: 6 statuses, transition rules enforced by the API **and** the database (008), atomic concurrent updates | `alerts`, 008, `PATCH /alerts/{id}/status` |
| Feedback: 4 outcomes (`true_positive`, `false_positive`, `benign_explained`, `needs_more_information`), notes, analyst identity taken from the login token, audit trail | `analyst_feedback`, `POST /alerts/{id}/feedback` |
| Feedback is time-stamped when it becomes available (`reviewed_at`); historical replay can't see later feedback | 001/003 `p_feedback_cutoff` |
| Search of similar reviewed incidents, already filtered by that cutoff, with its scoring weight off | semantic memory, `semantic_reviewed` adapter |

**Gaps:**
- Status and feedback are separate calls, so an alert can be closed or escalated without a recorded reason.
- One analyst alone can confirm a policy violation.
- NIST recommendations aren't tracked as decisions.
- Nothing learns from feedback.
- `analyst_feedback` has **0 rows**: there are no real analysts yet.

## 2. Human-centred validation: proposed features

### V1. Decision record required for consequential outcomes
Closing or escalating an alert becomes **one atomic decision**: status, outcome, reason code and written
rationale, saved together or not at all.

- **Reason codes** for every closure, e.g. `known_business_process`, `data_quality_issue`,
  `feature_mapping_artifact`, `authorised_activity`, `insufficient_evidence`, `confirmed_concern`.
- **Rationale required** (minimum length) for `closed_*`, `escalated` and `dismissed`.
- **Database-enforced:** a status change to these outcomes is refused unless a matching decision record
  from the same analyst exists in the same transaction. This is the same approach as 008.

### V2. Two-person rule (four-eyes) for the most consequential outcomes
`escalated` and `closed_policy_violation` take effect only after a **second, different reviewer**
(senior analyst or admin) confirms.

- The first analyst *proposes*; the alert shows "awaiting confirmation"; the confirmer accepts or returns
  it with a reason.
- Proposer ≠ confirmer, enforced in the database. Both decisions are audited.
- Every alert keeps its current status until confirmation, so the six existing statuses are unchanged
  and no data migrates.

### V3. Disagreement handling
If reviewers record conflicting outcomes on the same alert (e.g. one `true_positive`, one
`false_positive`), it goes to a senior analyst's queue. Conflicting labels are also excluded from
learning until resolved.

### V4. Recommended-action register
NIST recommendations become **proposed organisational actions** that a person approves, rejects or marks
as done, with a reason. Nothing is executed automatically, and actions against an individual are never
offered (unchanged rule).

### V5. Evidence-before-decision prompt (optional)
The decision form shows the evidence summary, agent findings and any after-the-assessment labels. The
decision record notes whether the analyst opened the investigation. This is informational, not a block.

### V6. Review queues and accountability
- Personal queue, confirmation queue and disagreement queue.
- Time in each status.
- "My decisions" history.
- Auditors see every decision; analysts can't edit or delete theirs (append-only, as with audit logs).

## 3. Feedback learning: governed, never automatic

**Principle.** Feedback is evidence for the *next version*, not a live control. Every learned change is
a new immutable version (e.g. `risk_v1.1`) that is evaluated offline, approved by an admin and audited,
and can be rolled back. `risk_v1.0`, the XGBoost model and threshold 0.9271, and all historical results
keep their versions. This matches your earlier rules: "no automatic scoring changes based on analyst
feedback" and "activation must use a separately versioned and evaluated configuration".

| Channel | What it learns | Risk | Proposed |
|---|---|---|---|
| **L1. Feedback analytics** | Alert precision by analyst verdict, per source (XGBoost vs risk engine); false-positive reasons; which features (via SHAP) drive false positives; reviewer agreement | none (read-only) | **now** |
| **L2. Reviewed-incident memory as context** | Confirmed cases appear as "similar past reviewed incidents" for analysts | low (context only, weight 0, time-cutoff safe) | **now** |
| **L3. Calibration proposals** | Offline job proposes new band thresholds or source weights from feedback, evaluates them on held-out data and writes a report; an admin publishes them as `risk_v1.1` | medium (governed) | **now** |
| **L4. Model retraining candidate** | Retrain XGBoost with feedback as extra labels, run it in **shadow mode** next to the current model (it scores but never alerts), compare, then approve or discard | high (needs your retraining approval) | **later** |
| **L5. Semantic reviewed-incident weight** | Evaluate whether similar confirmed incidents should add to the score | medium | **later**, inside L3 |

**Safeguards** (built into L1–L5):
- **Minimum volume.** No proposal from fewer than N decided alerts per source; N is configurable,
  initially 30.
- **Label quality.** `needs_more_information` and unresolved disagreements are excluded;
  `closed_policy_violation` labels count only once confirmed under V2.
- **Poisoning resistance.** Each analyst's share of training labels is capped, outlier reviewers are
  flagged, and two-person labels are weighted higher.
- **No time leakage.** Training uses only feedback with `reviewed_at` before the cutoff; evaluation
  splits by time and by employee.
- **Selection bias.** Feedback exists only for alerted days, so the system can't learn about misses from
  it alone. Mitigation: a small **random audit sample** of non-alerted days for analysts to label,
  clearly marked as such.
- **Drift and rollback.** Each version records its training-data window and metrics. Rollback means
  re-selecting the previous version (a configuration change, audited).
- **Privacy.** Feedback notes never go to external LLMs and are never embedded; only outcome and reason
  codes are used for learning.

## 4. Data reality and how it will be evaluated

There is no real analyst feedback. To build and test the learning loop, the plan uses **simulated analyst
feedback**: the CERT ground-truth labels on alerted days, converted into feedback with a configurable
error rate (e.g. 0 %, 10 %, 20 % wrong labels and one "poisoning" reviewer).

- It is generated **offline only** and never written to Supabase as real feedback.
- Reports label it as simulated.
- It shows whether the loop works and how robust it is to bad labels. It does **not** show real-world
  benefit: CERT shares its source with the training data, and real analysts behave differently.

## 5. Implementation outline (after approval)

| Part | Content |
|---|---|
| Migration **009** (manual deployment) | `alert_decisions` (proposal and confirmation, reason code, rationale, linked to feedback); reason codes; database checks (decision required, proposer ≠ confirmer, roles); `recommendation_actions`; `learning_runs` (version, data window, metrics, status proposed/approved/rejected, approver); `audit_sample` for random non-alerted days. RLS, explicit grants, append-only, audit triggers, same patterns as 001–008 |
| Services | `feedback/decisions.py`, `feedback/analytics.py`, `feedback/learning.py` (dataset builder with cutoffs, calibration proposal, evaluation), shadow-mode runner (L4, later) |
| API | `POST /alerts/{id}/decisions`, `POST /alerts/{id}/decisions/{id}/confirm` and `/return`, queue endpoints, `GET /feedback/analytics`, `GET /learning/runs`, admin `POST /learning/runs/{id}/approve` (publishes a new config version; two-admin rule optional), recommendation-action endpoints |
| Tests | atomic decision + status, two-person rule incl. self-confirmation refusal, disagreement routing, database enforcement bypass attempts, leakage cutoffs, poisoning and noise robustness, version isolation (`risk_v1.0` results untouched), live invariance |
| Reports | design, validation workflow, learning evaluation (simulated feedback), security review update, API catalogue update |

Estimated order: V1 → V2 → V3/V6 → L1 → L2 → L3 → V4 → V5. L4 (retraining) waits for a separate approval.

## 6. Decisions needed

1. **Learning mode:** governed offline learning (recommended) or automatic online learning (not
   recommended: it reverses your earlier rule and lets a few labels change live scores).
2. **Two-person rule scope:** `escalated` and `closed_policy_violation` (recommended), or every closure.
3. **Learning channels now:** L1 + L2 + L3 (recommended); L4 retraining later with shadow mode.
4. **Simulated feedback from CERT ground truth** for development and evaluation (offline, labelled simulated).
5. **Ordering:** do this as Phase 9b, before the React frontend (recommended, so the UI is built once
   against the final API).
