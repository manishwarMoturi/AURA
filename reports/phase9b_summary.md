# Phase 9b summary: human-centred security and controlled feedback learning

**Status:** the remaining offline work is complete and ready for your deployment decision. Nothing has been deployed. Phase 10 (frontend) has not started.

## 1. What was built

| Area | Delivered | Verified |
|---|---|---|
| Database (migration 009) | Revision 4. Revision 3 plus the F14 service-role status guard, found by this round's tests. | 545/545 local PostgreSQL 17 checks on the exact file |
| FastAPI integration (Part A) | Typed RPC support. Status endpoint switched to `aura_change_alert_status`; legacy feedback retired (410). 23 new operations: decisions, history, independent confirmation, disagreements and third-person resolution, stale recovery, withdrawal and supersession, urgent review, 7 review queues, advisory actions, similar reviewed incidents, analytics, candidate listing and review. AU409/412/428 mapping, sanitised errors, schema-readiness check (fails closed without 009). | 35/35 HTTP-over-SQL tests against real 009 SQL; OpenAPI and contract tests |
| Security tests (Part B) | Duplicate evidence, concurrent evidence change, the changed-evidence policy, re-authorisation on replay and confirmation, the service-role path, direct PostgREST bypass, forged identities, cutoff consistency across SQL / Python / analytics / retrieval, error sanitisation | All pass (`phase9b_security_review.md` §3) |
| Feedback analytics (Part C) | `feedback_eligibility_v1`-based analytics: no-data vs zero, no accuracy claims, no ranking of people | Counts equal the SQL policy |
| Offline learning (Part D) | Learning policy fixed before experiments; insufficient-feedback path; candidates derived and hashed like 009 | 9/9 unit and artefact checks |
| Noise experiments (Part E) | 3 noise models × 4 levels × 5 seeds = 60 runs; held-out evaluation | Baseline reproduced exactly (Phase 6 tp/fp) |

## 2. Main findings

1. **No scoring change is justified.** 0 of 60 simulated-feedback runs produced a candidate that passed the guard, so risk_v1.0 is retained in every run.
2. **The guard matters.** Ignoring it would have picked a configuration worse on held-out data in 7 runs (F1 as low as 0.080 against 0.610). The best possible gain in the grid is modest (ground-truth ceiling F1 0.645), and feedback could not detect it reliably (`feedback_learning_report.md`).
3. **Two-person review filtered label noise** in simulation, for example 20% injected → 11.3% in eligible labels. This assumes independent reviewers.
4. **One real database defect (F14)** was found by the new tests: the service-role maintenance path could contradict human decisions. It is fixed in Revision 4.

## 3. Test totals (this round)

| Category | Pass | Fail | Deferred |
|---|---|---|---|
| sql_local: migrations 001–009 (Revision 4) | 545 | 0 | 0 |
| http_sql_local / sql_local / synthetic_unit: `test_phase9b_api_sql.py` | 35 | 0 | 2 |
| synthetic_unit / offline_experiment: `test_feedback_learning.py` | 9 | 0 | 0 |
| Phase 9 API suites (auth / authorization / endpoints / contracts) | 77 | 0 | 1 |
| Earlier-phase offline regression (26 suites, `phase9b_regression.log`) | all exit 0 | 0 after rerun* | live-only blocked by design |
| supabase_live_user: `test_phase9b_live.py` | 0 | 0 | 12 |
| Phase 9 identity tests (`test_supabase.py`) | 0 | 0 | 11 |

\* In the batch run, `test_timeline_persistence`'s nested validator subprocess exceeded its 900 s timeout once. Standalone reruns passed: validator 545/545 and the suite 8 pass / 0 fail.

**Phase 9b security validation is not complete.** Real signed-in user tests have not run.

## 4. Invariance

- **Unchanged:** models, the XGBoost threshold, `scoring_config_v1.json` (file hash `b171ba19…9ab7`, content `47cb176e…2970`), normalization tables, agents and timelines.
- **No Supabase writes this round.** The only live access was a read-only RPC probe by the dry run, which showed 009 absent.
- **Live data as last verified:** 671 risk assessments, 3,355 agent/consensus records, 24 demo alerts (all open), 12 timelines, 33 mappings, 187 recommendations, 960 memories, 0 analyst feedback.
- No simulated feedback or candidate was written anywhere, and external LLM calls stay disabled.

## 5. Deployment checklist (do not run until you approve)

**Before deploying.**
1. Confirm the file hash: `sha256sum backend/database/migrations/proposed/009_human_centered_feedback.sql` must give `995b0f44d09a2764378a1a1adfd6f2e8e02726e7ef236dd257df389416e22161`.
2. Deploy together with this API version. The old Phase 9 status and feedback paths stop working once 009 is in. Stop any running API process first.

**Deploy.**

3. Supabase Dashboard → SQL Editor → paste the **whole** file → Run once. It is a single transaction: it applies completely or not at all. Expected: "Success. No rows returned".
4. Run `select public.aura_feedback_schema_report();` and send me the output. I will compare it with `reports/migration_009_expected_local.json` (tables, RLS, 11 RPCs, privileges, frozen publication, `status_maintenance_guard: true`, function body MD5s).

**Verify through the API (read-only).**

5. Start the API (`venv\Scripts\python.exe -m uvicorn backend.api.main:app --workers 1 --port 8000`). Check `GET /api/v1/health/ready` gives `checks.schema_009 = "ok"`.
6. Run `venv\Scripts\python.exe scripts\test_api_live.py`. It is 009-aware, and the service path must now be limited to `open` ↔ `under_review`.

**Real-user tests (needs the 5 accounts; see `auth_test_account_setup.md`).**

7. Create five test accounts in Supabase Auth:
   - an analyst;
   - senior #1;
   - senior #2 (or an admin), the independent reviewer;
   - an auditor;
   - an outsider with no access row.

   Optionally add a third senior or admin to run disagreement resolution live.
8. Add their credentials to `.env` (never commit or share). Then run:
   - `scripts\test_phase9b_live.py --execute` (12 checks, isolated `aura_selftest_9b` fixture, erased at the end);
   - `scripts\test_supabase.py` (the 11 Phase 9 identity tests).
9. Send me the results. Phase 9b security validation is complete only when both suites pass with real users.

**Rollback (only if needed, and only with your approval).** Paste `009_rollback.sql` (SHA-256 `09d65c1f…a192`) the same way. It **deletes all 009 records** (decisions, reviews, actions, candidates) and restores the 008 privileges. The 24 demo alerts and earlier data are not affected.

## 6. Remaining work and limits

- **Deferred until deployment:**
  - live deployment of 009 (your approval);
  - the real-user tests (accounts);
  - the pgvector/HNSW behaviour of `match_reviewed_incidents`.
- **Inherent limits:**
  - owner and admin roles can still bypass triggers, so the audit log is not tamper-proof;
  - simulated feedback is not analyst behaviour;
  - CERT has shared provenance with the training data, and the insider counts are small.

## 7. Deliverables

| Report | Content |
|---|---|
| `phase9b_api_implementation_report.md` | API components, operations, concurrency, consumer changes, results |
| `phase9b_security_review.md` | Revision 4 (F14), Part B tests, API review, limitations |
| `phase9b_test_results.json` | All counts, categories, deferred items |
| `phase9b_live_test_results.json` | Live suite status (12 deferred) |
| `phase9b_openapi.json`, `phase9b_frontend_contract.md` | API contract for Phase 10 |
| `feedback_analytics_report.md`, `feedback_analytics_local_example.json` | Part C |
| `feedback_learning_report.md`, `feedback_noise_experiment.csv`, `candidate_evaluation_results.json` | Parts D and E |
| `human_centered_workflow.md` | The workflow and its guarantees |
| `migration_009_validation_report.md` | Local validation, with the Revision 4 addendum |
| `research_evidence_manifest.md` | §6c updated: claims, commands, hashes, seeds, negative findings |
| `auth_test_account_setup.md` | Phase 9b accounts (SENIOR2) and live run |

## Update 2026-12-17: migration 009 Revision 4 deployed; readiness fixed
- **Deployment.** The user deployed Revision 4 (SHA `995b0f44…2161`) manually. The live `aura_feedback_schema_report()` matches the reviewed local manifest. All 46 functions that 009 creates are identical. Guard, freeze, closed privileges, RLS and templates are verified.
- **Readiness.** `/health/ready` reported `schema_009 = drift`. The cause was line endings: the SQL Editor stored CRLF in the bodies of 26 functions from migrations 001–008. A second cause was the local `real[]` stand-in for `extensions.vector`. No security difference was found. The comparison now accepts only these two documented differences and compares more attributes than before; see `phase9b_schema_readiness_fix.md`. After the API restart: `schema_009 = ok`.
- **Still deferred.** The real-user live tests (`test_phase9b_live.py --execute`, the 11 Phase 9 identity tests) wait for the 5 Supabase Auth test accounts. Phase 9b security validation is not complete until they pass.
