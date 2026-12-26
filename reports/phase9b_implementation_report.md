# Phase 9b implementation report: migration 009 Revision 3

> **Superseded (2026-12-17).** This report describes the Revision 3 round. Current state: migration 009
> **Revision 4**, the Phase 9b API, feedback analytics and the offline learning experiments are implemented — see
> `phase9b_summary.md` (overview, deployment checklist), `phase9b_api_implementation_report.md`,
> `phase9b_security_review.md` and `feedback_learning_report.md`. The deployment instructions in section 4 below
> are replaced by the checklist in `phase9b_summary.md`.

**Date:** 2026-12-17.

**Status:** database layer complete and locally validated. Not deployed. API and offline-learning layers not started.

## 1. Status by component

| Component | Implemented | Locally validated | Live validated |
|---|---|---|---|
| Migration 009 rev 3 (structured decisions, two-person rule, disagreements and third-person resolution, stale recovery, urgent review, immutable history, action register with templates, candidate governance, publication freeze, eligibility policy, legacy retrieval fix) | yes | **yes, 191/191 + 14/14 clean** | no, not deployed |
| Rollback `009_rollback.sql` | yes | yes (identical pre-009 snapshot, re-apply OK) | no |
| `backend/services/feedback/policy.py` (reason codes, decision kinds, templates, states) | yes | indirectly (SQL mirror) | n/a |
| `backend/services/feedback/eligibility.py` (Python mirror of the eligibility policy) | yes | yes (511 evaluations equal to SQL) | n/a |
| `backend/services/feedback/canonical.py` (independent jsonb-canonical config hash) | yes | yes (database hash = Python hash; tampered hash refused) | n/a |
| FastAPI Phase 9b endpoints; switching status and feedback endpoints to RPCs | **no** | no | no |
| Feedback analytics service | **no** | no | no |
| Offline candidate generation and simulated-feedback noise experiments | **no** | no | no |
| Real-user tests (analyst, two seniors or admin, auditor, unauthorised user) | test plan only | no | **deferred** (no Supabase Auth accounts) |

## 2. Results

**Local PostgreSQL validation (PostgreSQL 17, throwaway cluster):** 534/534 passed.

| Group | Passed |
|---|---|
| Existing 001–008 groups | 329/329 |
| `009` | 191/191 |
| `009-clean` | 14/14 |

The detailed coverage is in `migration_009_validation_report.md` and `phase9b_test_results.json`.

**Feedback eligibility, SQL vs Python mirror.** 511 evaluations: 7 employee-days × 73 cutoffs. Zero mismatches.

| Status | Evaluations |
|---|---|
| `eligible` | 47 |
| `conflict` | 41 |
| `outstanding_review` | 12 |
| `partially_reviewed` | 5 |
| `needs_more_information` | 17 |
| `no_effective_decision` | 284 |
| `no_alert` | 105 |

**API regression (offline).** API code is unchanged in this revision.

| Suite | Result |
|---|---|
| `test_api_auth` | 22 passed |
| `test_api_authorization` | 16 passed, 1 deferred (the 11 live identity tests) |
| `test_api_contracts` | 9 passed |
| `test_api_endpoints` | 31 passed |
| Failures | 0 |

**Invariance.** Nothing touched Supabase: no models, thresholds, `risk_v1.0`, risk scores, agent results, timelines or demonstration alerts changed. External LLM calls stayed disabled.

## 3. Remaining implementation tasks, in order

1. **API integration** (needed before or with deployment, because 009 closes the direct write paths):
   - add `rpc()` to the PostgREST backend;
   - switch `PATCH /alerts/{id}/status` to `aura_change_alert_status` and `POST /alerts/{id}/feedback` to `aura_submit_decision`;
   - add the review router: decisions, reviews, resolution, void-stale, withdraw, urgent review, history, queues, actions, similar incidents, candidate list and review;
   - map AU409 → 409, AU412 → 412 and AU428 → 428;
   - regenerate OpenAPI and update the frontend contract;
   - add API tests run against the real 009 SQL on the local cluster.
2. **Feedback analytics:** a service that reads decisions and labels through `eligibility.py`. It must not report confirmation rates as model accuracy.
3. **Offline learning:**
   - candidate generation (tuning partition only, minimum sample size, a cap per reviewer, a random sample of non-alert days);
   - simulated-feedback noise experiments at 0/5/10/20% with fixed seeds and user-disjoint partitions, with the held-out partition never used for selection;
   - deliverables: `feedback_noise_experiment.csv`, `candidate_evaluation_results.json`, `feedback_learning_report.md`.
4. **Documentation:** `human_centered_workflow.md`.
5. **Live work, after your approval:**
   - deploy 009;
   - verify the live database with a read-only script (`aura_feedback_schema_report()` and function-body md5s compared with the local run);
   - live service-role checks;
   - adapt `scripts/test_supabase.py`, whose old direct feedback-insert path is now refused by design;
   - the real-user tests, once accounts exist.

## 4. Deployment instructions (do not run until you approve)

1. **Prerequisite:** decide whether the API switch (task 1) must be ready first. Until it is, analysts cannot review alerts through the API (403 on the two endpoints).
2. **Check the file.** Open the file in the editor. Check that its SHA-256 on disk is `cefe66b7be36c2d884a51280015db656e80eb8b6d82fc09657ccdf508650938e`.
3. **Run it.** In the Supabase dashboard, open **SQL Editor → New query** and paste the whole of `backend/database/migrations/proposed/009_human_centered_feedback.sql`. Run it once.
   - It is one transaction: it either applies completely or not at all.
   - The expected result is "Success. No rows returned".
4. **Verify.** Run `select public.aura_feedback_schema_report();` in the same editor and send me the output. I will compare it with the local run, including the effective privileges, the frozen-publication flag and the function-body md5s.
5. **Rollback, if needed.** Run `backend/database/migrations/proposed/009_rollback.sql` the same way.
   - It deletes all 009 decision, action and candidate records.
   - It restores the pre-009 grants and 003's retrieval function.

**Approval needed:** I have not deployed anything. Phase 10 has not started, and no candidate configuration exists or is active. Phase 9b security validation is **not** complete until the real signed-in user tests pass.
