# Feedback analytics (Phase 9b, Part C)

**Endpoint:** `GET /api/v1/feedback/analytics` (analyst, senior analyst, admin, auditor; scoped to the caller's datasets).

**Implementation:** `backend/services/feedback/analytics.py::compute_analytics`, fed by `ReviewGateway.fetch_all`. Every read uses the caller's own JWT, so RLS applies.

**Policy:** learning eligibility comes from `feedback_eligibility_v1`, the same code that offline candidate generation uses. The SQL function behind similar-incident retrieval agrees with it; this is tested.

## 1. What it reports

| Section | Content |
|---|---|
| `alerts` | Total; reviewed with a decision in force; with any decision; never reviewed; review coverage (value, numerator, denominator); status distribution |
| `decisions` | Total; by state (effective, pending_confirmation, confirmed, rejected, disputed, resolved, superseded, withdrawn, suspended, stale); by kind; pending confirmations; unresolved disagreements |
| `outcomes_in_force`, `reason_codes_in_force`, `false_positive_reasons` | Outcome and reason-code distributions of decisions currently in force, using the final resolved outcome and reason |
| `learning_eligibility` | Per employee-day: counts for all 7 statuses (eligible, no_alert, outstanding_review, no_effective_decision, partially_reviewed, needs_more_information, conflict); eligible positives and negatives |
| `two_person_review` | Verdict counts; confirmation and disagreement rates (agreement, not accuracy); disagreement states; which side resolutions supported |
| `turnaround` | Alert creation → first decision in force; proposal → confirmation (n, median, p90 hours) |
| `coverage` | By dataset, activity month and risk band. Alerts not linked to an assessment are reported as `no_linked_assessment`, never as low risk. |
| `reviewer_workload` | Number of distinct proposers and sorted workload shares, without identities |
| `advisory_actions` | By status and category; proposal → decision time; completion marked "reported, not independently verified" |
| `urgent_review_requests` | Count |
| `caveats`, `scope`, `as_of`, `complete` | Interpretation limits; caller scope; time of computation; whether every row was read (cap 20,000 rows per table, otherwise `complete: false`) |

## 2. Interpretation rules built into the output

- **Not accuracy.** Confirmation and agreement rates are labelled as agreement between reviewers. Analyst judgement is not ground truth. The first caveat says so in every response.
- **No data is not zero.** A rate with a zero denominator is `{"value": null, "no_data": true}`, never 0. A median with no observations is `no_data`. Tested: dataset B has 0 reviews, so its turnaround is `no_data` and its review coverage is the real `0.0`.
- **Unreviewed is not negative.** Unreviewed alerts count against coverage only; they never become negative labels. `partially_reviewed` and `no_effective_decision` days are not eligible.
- **No ranking of people.** Reviewer workload is a list of anonymous shares, with no per-person accuracy, speed or score.
- **No inference about employees.** No statistic is evidence about an employee's intent; this is caveat 5.

## 3. Verified locally against the real migration 009 SQL

Test: `scripts/test_phase9b_api_sql.py`, "analytics use feedback_eligibility_v1".

1. The API's employee-day status counts equal a direct SQL evaluation of `aura_employee_day_label_at` over the same alerts.
2. Zero is distinguished from no data, as described above.
3. A dataset-B analyst sees only dataset B's 3 alerts, and none of dataset A's 20.

**Example output.** The full output is in `reports/feedback_analytics_local_example.json`. The data is synthetic, local and scripted, so the counts reflect the test scenario, not real workload.

| Field | Value (dataset A, after the scripted decision scenario) |
|---|---|
| Alerts total / reviewed in force / never reviewed | 20 / 6 / 11; coverage 0.30 (6/20) |
| Decisions by state | effective 4, pending_confirmation 2, confirmed 1, resolved 1, superseded 2, suspended 1, stale 1 |
| Employee-day eligibility | eligible 5 (1 positive, 4 negative), outstanding_review 2, no_effective_decision 12, needs_more_information 1 |
| Two-person verdicts | confirm 1, disagree 1. Confirmation "rate" 0.5 (n = 2), which is agreement, not accuracy. |
| Reviewer workload | 3 proposers; shares 0.67 / 0.17 / 0.17 |
| Advisory actions | 2 (1 proposed, 1 completed and reported, not verified) |

Turnaround in this example is about 16.5 years. The synthetic alerts are dated 2010 and the decisions are dated today, so this is a fixture artefact. In operation, alerts are created when assessed.

## 4. Live status

Migration 009 is not deployed, so the live endpoint answers 503 `schema_not_ready` (fail closed, tested). The live database holds no analyst decisions (`analyst_feedback` = 0 rows), so live analytics would show 24 open alerts, coverage 0 (0/24), and `no_data` for every rate.

## 5. Limitations

- Analytics read rows through the user's own PostgREST client, capped at 20,000 rows per table. That is ample for the prototype; above it, `complete` becomes `false` and a database-side aggregate would be needed.
- Coverage by risk band depends on `alerts.risk_assessment_id`. XGBoost alerts created before Phase 6 linking show `no_linked_assessment`.
- Turnaround measures time from alert creation. In historical replays of CERT data this is meaningless, so it should be read only for operational alerts.
