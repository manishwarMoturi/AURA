# Feedback learning eligibility policy (`feedback_eligibility_v1`)

There is one policy. It is defined in SQL as `aura_employee_day_label_at(employee_id, activity_date, T)` in migration 009. A line-for-line Python mirror is `backend/services/feedback/eligibility.py` (`employee_day_label`, `employee_day_labels`, `training_samples`).

- 511 (employee-day × cutoff) evaluations, covering all seven statuses, gave identical results in SQL and Python. The cutoffs were every decision and alert timestamp ±1 µs, plus a final cutoff one hour after the last event.
- Similar-incident retrieval (`match_reviewed_incidents`) and the legacy 003 `match_behavioral_memory` run the SQL function.
- Feedback analytics and offline candidate generation must call the Python mirror. Those modules are not written yet: see the implementation report.

Analyst feedback is **reviewed human judgement, not ground truth.** A confirmation rate is not model accuracy.

## Unit of learning

The unit is one sample per **employee-day**. All alerts for that day count together, including alerts from different detection or model versions, so a day can never produce duplicate samples.

## A decision is in force at time T only if

1. it became effective strictly **before** T (`effective_from < T`), and
2. it had not stopped being in force by T (`effective_until` is NULL or after T).

**When a decision becomes effective (`effective_from`):**

| Kind of decision | Effective from |
|---|---|
| Routine decision | Submission |
| Two-person decision | Confirmation |
| Disputed decision | Resolution |

**When it stops (`effective_until`):** it is superseded by a newer decision, or **suspended** because the alert was reopened, de-escalated or moved back to open.

These periods are kept forever, so the label as of an earlier T never changes when later corrections happen. The tests check this.

Pending, rejected, withdrawn, disputed and stale decisions never have `effective_from`, so they are never in force.

## Status of an employee-day at T, checked in this order

| Status | Meaning | Learning sample? |
|---|---|---|
| `no_alert` | No alert for that day existed at T | no |
| `outstanding_review` | A two-person decision on any of the day's alerts was pending or disputed at T | no (unresolved) |
| `no_effective_decision` | Alerts exist, but none had a decision in force (including after reopening) | no |
| `partially_reviewed` | Some of the day's alerts had no decision in force | no (an unreviewed alert must not become a negative) |
| `needs_more_information` | Any decision in force is NMI | no (never positive or negative) |
| `conflict` | Decisions in force disagree (label 1 vs 0) | no. Counted and reported |
| `eligible` | All of the day's alerts have decisions in force that agree | **yes**: label 1 for true_positive; 0 for false_positive or benign_explained |

## Rules that apply to every eligible sample

- **Final position wins.** For a resolved dispute, the outcome, reason and rationale come from the **resolution**, not the original disputed rationale.
- **Tie order.** The reported outcome, reason and rationale come from the decision that became effective most recently. Ties are broken by decision id.
- **Default cutoff.** For detection-time use, the default cutoff is the start of the evaluated day. Later context can be requested explicitly and is then flagged `is_later_context`.
- **Simulated feedback stays separate.** Feedback simulated from CERT labels never enters the operational tables. Candidates built from it are tagged `simulated_offline` and can never be `eligible_for_review` (database constraint).
- **Pre-009 feedback is ignored.** `analyst_feedback` rows written before 009 have no decision and are never learning labels. Live Supabase has 0 such rows.
