# AURA Phase 6: Adaptive Risk Scoring Engine, results (2026-12-16)

The scores below rank days for human review. **They are not probabilities of malicious intent and are not evidence of wrongdoing**, and they must never drive employment or disciplinary decisions. Every number comes from an executed run:

| Results | File |
|---|---|
| Model comparison | `risk_model_comparison.csv` |
| Ablations | `risk_ablation_results.csv` |
| Full evaluation | `risk_evaluation_results.json` |
| Risk-engine tests | `risk_scoring_test_results.json` |
| Migration 004 validation | `migration_validation_local.json` |

## Summary
- **Engine.** Built as designed. Three aggregation methods were compared, the configuration was frozen on tuning users, and only then was it scored on held-out users.
- **Day-level results.** At about 5 alerts per 1,000 normal days on held-out users, the selected engine caught **more suspicious days (54.6%)** than XGBoost alone (47.7%), with a higher **PR-AUC (0.640 vs 0.599)**.
  - It used more workload to do so (5.0 vs 3.0 alerts per 1,000).
  - Its precision was lower (0.654 vs 0.754).
- **User-level results.** It flagged **fewer insiders on held-out users (5 of 11 vs 6 of 11)**.
- **Uncertainty.** With only 10 tuning and 11 held-out insiders, every user-level 95% bootstrap interval overlaps. **The evidence does not show the combined engine is better than XGBoost alone.**
- **What it adds.** A review-priority layer with personal-baseline evidence, explicit incomplete and cold-start states, and temporal accumulation.
- **Migration 004.** Validated locally (48/48) and **deployed live** (run by you in the SQL Editor; verified 2026-12-16).
- **Live integration (final).** The frozen `risk_v1.0` configuration is published live with its original hash; 671 assessments are stored for the 16 seeded employees; all 24 alerts carry a traceable risk score; 3 `risk_engine` review alerts were opened for days XGBoost missed; a full second pass created nothing and changed nothing. All 5 live risk tests pass. See *Final live integration* at the end.

## 1–2. Evaluation population and partitions
- **Population:** 370 users (70 insiders, 300 normal), 359 with activity, 24,696 active user-days, 1,364 suspicious days. Details are in `risk_evaluation_dataset.md`.
- **Partitions:** user-disjoint, following the HF split.

| Partition | Insiders | Normal users | Suspicious days | Normal-user days | Use |
|---|---|---|---|---|---|
| tuning (HF validation) | 10 | 131 | 180 | 8,842 | Fitting the normalisation and all selection |
| held-out (HF test) | 11 | 134 | 218 | 9,581 | Scored once, after freezing |
| in-sample (HF train) | 49 | 24 | 966 | 1,641 | Reported only; XGBoost was trained on these users |

## 3–4. Aggregation comparison and selected method
The grid was 81 configurations: 3 methods × UEBA weight {0.5, 1, 2} × k {2, 4, 8} × tail start {0.90, 0.95, 0.99}.
- **Daily bands:** fitted from workload budgets on tuning normal days (medium 50, high 5, critical 1 per 1,000), each band on the days eligible for it after the corroboration rules.
- **Selection objective:** suspicious-day recall at ≤ 5 high-band days per 1,000 normal days. Configurations over budget were excluded.

Best of each method, daily basis, at 5 per 1,000:

| Method (best parameters) | Tuning recall | Tuning PR-AUC | Tuning users | Held-out recall | Held-out PR-AUC | Held-out users | Held-out workload (per 1,000) |
|---|---|---|---|---|---|---|---|
| weighted mean + corroboration (UEBA 0.5, k 2, tail 0.9) | 0.394 | 0.306 | 8/10 | 0.431 | 0.313 | 8/11 | 5.43 |
| **noisy-OR (UEBA 1, k 2, tail 0.9)** | **0.406** | 0.463 | **9/10** | 0.417 | 0.512 | 7/11 | 5.43 |
| max + corroboration bonus (UEBA 1, k 4, tail 0.9) | 0.389 | 0.507 | 8/10 | 0.431 | 0.578 | 8/11 | 4.91 |

**Noisy-OR was selected** because it had the highest tuning recall, so weighted mean, the initial candidate, was not kept. The three methods are within noise of each other on tuning (about one insider apart).

Held-out users (not used for any choice) show a hint that max + corroboration bonus and weighted mean find more distinct insiders: 8 vs 7. Changing the selection because of this would be tuning on held-out users, so it was **not** done. It is recorded for the next evaluation on new data.

## 5. Source weights
- XGBoost 1.0 (required).
- UEBA 1.0 (required).
- Isolation Forest **0.0** (optional, experimental).
- Semantic reviewed incidents 0.5 (optional; `not_available` everywhere offline because no reviews exist).
- UEBA group weights are 1.0, except web volume and job sites at 0.5. k = 2, and the cap for ordinary activity alone is 0.5.

## 6. Risk bands (from workload budgets, not hand-picked)
- **Daily:** medium 81.47, high 94.99, critical 96.93. Band basis is **accumulated**, so the daily bands only set critical.
- **Accumulated:** medium 26.33, **high 58.65** (bisection so that high-band days total ≤ 5 per 1,000 tuning normal days).
- **Critical** needs that day's own corroborated daily score of at least 96.93.

Workload trade-off on held-out users:

| Budget (fitted on tuning) | XGBoost alone: recall / workload per 1,000 / users | Engine: recall / workload per 1,000 / users |
|---|---|---|
| 1 per 1,000 | 0.381 / 0.31 / 6 | 0.436 / 0.94 / 5 |
| 5 per 1,000 | 0.477 / 3.03 / 6 | 0.546 / 5.01 / 5 |
| 10 per 1,000 | 0.528 / 9.08 / 6 | 0.619 / 9.29 / 6 |
| deployed threshold 0.9271 | 0.596 / 12.84 / 6 | – |

## 7–8. Temporal half-life; daily vs accumulated
The temporal grid was run on tuning users only: band basis {accumulated, max} × half-life {3, 7, 14} × gain {0.5, 1}. The objective was recall plus user detection, within budget.

**Selected: accumulated basis, half-life 3 days, gain 0.5.** It reached tuning recall 0.489 and 9/10 users, against 0.406 and 9/10 for daily scoring.

| | Tuning recall | Tuning PR-AUC | Tuning users | Held-out recall | Held-out PR-AUC | Held-out users |
|---|---|---|---|---|---|---|
| Daily only (noisy-OR) | 0.406 | 0.463 | 9/10 | 0.417 | 0.512 | 7/11 |
| **Accumulated, half-life 3 (selected)** | 0.489 | 0.574 | 9/10 | 0.546 | 0.640 | 5/11 |
| Accumulated, half-life 7 (ablation) | 0.533 | 0.614 | 7/10 | 0.619 | 0.680 | 5/11 |
| max(daily, accumulated), half-life 7 (ablation) | 0.428 | 0.473 | 9/10 | 0.454 | 0.516 | 7/11 |

Accumulation catches more of the long scenario-2 incidents, which are 202 of the 218 held-out suspicious days, so day recall and PR-AUC rise. It lost the short incidents of two held-out insiders. **Day recall is dominated by scenario 2; user detection is the better measure for short incidents.**

## 9. XGBoost alone vs combined, and analyst workload
Held-out users; 95% user-level bootstrap intervals (300 resamples) in brackets.

| Variant | Recall | Precision | PR-AUC | Workload per 1,000 normal days | Insiders detected | Median latency |
|---|---|---|---|---|---|---|
| XGBoost, deployed 0.9271 | 0.596 [0.25–0.85] | 0.402 | 0.599 | 12.84 [5.9–23.2] | 6/11 | 0 d |
| XGBoost alone, 5 per 1,000 | 0.477 [0.21–0.63] | 0.754 | 0.599 [0.27–0.79] | 3.03 | 6/11 | 0 d |
| UEBA alone, 5 per 1,000 | 0.028 | 0.079 | 0.041 | 6.99 | 5/11 | 28 d |
| Isolation Forest alone, 5 per 1,000 | 0.069 | 0.176 | 0.100 | 0.00 | 3/11 | 1 d |
| **Engine risk_v1.0, 5 per 1,000** | **0.546 [0.23–0.73]** | 0.654 | **0.640 [0.27–0.84]** | 5.01 [2.5–8.6] | 5/11 | 1 d |

**Per scenario (held-out insiders detected), engine vs XGBoost at 5 per 1,000:**
- Scenario 1: 1/2 vs 2/2.
- Scenario 2: 4/5 vs 4/5.
- Scenario 3: **0/4 vs 0/4**. Only the unselected daily max + bonus variant flagged any (2/4).

**XGBoost misses on held-out users:** the deployed threshold missed 88 suspicious days, and the engine put 6 of them in the high band. The engine missed 17 days that the deployed XGBoost caught; that threshold runs at 2.6× the workload.

**Insiders' non-incident days:** the engine alerts on 30.6 per 1,000 vs 10.2 for XGBoost at 5 per 1,000. Accumulated risk persists for a few days after an incident.

**Workload:** the main saving relative to today's deployment comes from running at a fixed budget (12.8 → 5.0 alerts per 1,000 normal days, −61%). XGBoost alone at the same budget achieves a similar saving.

## 10. Ablations
Bands were re-fitted on tuning users for each row.

| Ablation | Held-out recall | Held-out PR-AUC | Workload per 1,000 | Users | Tuning recall / users |
|---|---|---|---|---|---|
| selected | 0.546 | 0.640 | 5.01 | 5/11 | 0.489 / 9 |
| no XGBoost | 0.018 | 0.039 | 6.99 | 2/11 | 0.039 / 5 |
| no UEBA | 0.587 | 0.632 | 2.51 | 5/11 | 0.450 / 6 |
| + Isolation Forest, weight 0.25 | 0.546 | 0.641 | 4.18 | 5/11 | 0.489 / 9 |
| + Isolation Forest, weight 0.5 | 0.546 | 0.642 | 4.07 | 5/11 | 0.489 / **8** |
| no corroboration requirement | 0.550 | 0.640 | 3.55 | 6/11 | 0.494 / 9 |
| corroboration ignoring overlap | 0.560 | 0.640 | 5.64 | 6/11 | 0.500 / 9 |
| no temporal (daily only) | 0.417 | 0.512 | 5.43 | 7/11 | 0.406 / 9 |

- **XGBoost** carries almost all of the signal.
- **UEBA** added 3 tuning users (6 → 9) but nothing measurable on held-out users.
- **Isolation Forest** gave no tuning improvement (weight 0.5 lost a user), so it **stays at weight 0**.
- **Corroboration requirement:** removing it changes little. It is kept as a safety rule, so that agreement on duplicated evidence never escalates a day to high or critical.

## 11–14. Examples (real held-out CERT records, frozen v1 engine)
- **Normal (IWM0816, 2010-08-26):** complete, daily 38.98, accumulated 1.32, band **low**.
  - XGBoost contribution 0.39 (logon/http).
  - UEBA 0.0, with no notable personal deviation.
  - Semantic `not_available`, which is optional and not counted as low risk.
- **Unusual, missed by XGBoost (BTL0226, 2010-10-08; a ground-truth incident day):** XGBoost classed the day `normal` at threshold 0.9271.
  - Contributions: XGBoost 0.79 (http/logon) and UEBA 0.95, driven by **removable-media file copies** (domain: file).
  - The evidence is non-duplicated, so the day is corroborated: daily 98.96, accumulated 63.8, band **critical**.
  - This is a review priority, not a finding.
- **Incomplete (ADC0391, 2010-12-09):** UEBA is `insufficient_history` (cold start), so coverage is 0.5.
  - Status `incomplete`, **band withheld**, so it is not shown as low.
  - Warnings: "required source ueba: insufficient_history … not treated as normal".
- **Temporal accumulation (EGD0132, scenario 2):** 83 days.
  - During the incident, daily scores sit at 100 on activity days, and the accumulated score stays at 70–83 across weekends: Friday 82.6 → Monday 70.7 after a 3-day decay.
  - It decays after the incident ends.

## 15. Migration 004 status
- **Local validation:** throwaway PostgreSQL 17.5, applied on top of populated 001–003 data and re-applied for idempotency: **48/48 new checks pass**, and the 111 existing checks still pass (159/159).
  - Two real defects were found and fixed during validation. The `created_by` default called a revoked function as the caller, and the assessment audit check was miscounted.
- **Live:** **deployed** (you ran it in the SQL Editor; the first attempt had not committed in the backend's project, the re-run did). Verified live through `aura_risk_schema_report()`: both tables have RLS; policies `ra_select`, `rsc_insert_admin`, `rsc_select`; 31 constraints and 11 triggers on the 3 affected tables; anon has 0 grants; service_role has no DELETE or TRUNCATE on either table.

## 16. Tests

| Suite | Pass | Fail | Blocked |
|---|---|---|---|
| test_risk_scoring.py (synthetic unit) | 27 | 0 | 0 |
| test_risk_temporal.py (synthetic unit) | 10 | 0 | 0 |
| test_risk_integration.py (CERT records + local database) | 16 | 0 | 0 |
| test_risk_integration.py (live Supabase) | **5** | 0 | 0 |
| validate_migrations_local.py (SQL checks, incl. 004; 005 added in Phase 7a: 215) | 159 | 0 | 0 |
| Regression of earlier suites (supabase / behavioural memory / semantic / UEBA) | 47 / 18 / 17 / 19 | 0 | 11 deferred identity tests |

The CERT integration tests cover:
- the engine reproducing the vectorised evaluation on 300 days (max diff 4.8e-05, from 4-decimal rounding);
- an XGBoost miss raised by UEBA, and a cold start shown as incomplete;
- failed and missing sources, and refusal of future state;
- persisting 23 days for BDV0168 idempotently, opening one `risk_engine` review alert, and copying `risk_score` from the stored assessment;
- keeping `under_review` and the v1 score when a v1.1 assessment is added;
- consistency violations rejected, immutable configurations, and audit entries.

## 17. Execution time and memory
- **Extraction:** 1,250 s; peak 3.17 GB during the single http.csv pass.
- **Signals:** 486 s (4 workers); main process 782 MB.
- **Evaluation:** 75 s for the 81-configuration grid, 12 temporal configurations, baselines, ablations and bootstrap (SHAP on 24,696 days took 13 s); peak 785 MB.
- **Engine:** 2.6 ms per assessment (500 days). Assessing and storing adds 6.7 ms per day on top of the existing analysis (238 ms per day locally, 30 days). Live Supabase: **1,898 ms per assessment** end to end (1,273.5 s for 671 days, idempotency pass), dominated by re-running the behavioral analysis over the network; reading all 671 stored assessments takes 3.9 s (16 requests). Peak RSS of the live seeding process: 203 MB.

## 18. Remaining limitations
- **Small samples.** There are 10 tuning and 11 held-out insiders, and the 95% intervals are wide (held-out user detection is 18–73%). No difference between methods is statistically established.
- **Selection objective.** The objective, day recall, weights long scenario-2 incidents heavily. Scenario 3 (2-day incidents) is missed by XGBoost and by the selected engine on held-out users.
- **Saturation.** UEBA with k = 2 saturates, so many incident days score exactly 100. The ranking has ties at the top, and this cannot be fixed without re-tuning.
- **Shared provenance.** XGBoost was trained on HF data derived from the same CERT r4.2 release. This is not independent external validation.
- **Imperfectly mapped features.** Three HTTP features remain imperfect: `http_after_hours` 73.1%, `http_job_sites` 60.8%, `http_cloud_storage` 85.4%.
- **Calibration.** XGBoost scores are uncalibrated, and the percentiles are rankings among tuning normal days.
- **Isolation Forest** remains experimental and has weight 0.
- **Semantic source.** No reviewed incidents exist, so it is `not_available` everywhere. Its weight is untested.
- **Deferred tests.** The 11 live identity-based authorization tests remain deferred (no Supabase Auth test accounts); they are not counted as passed.
- **Enriched population.** Precision is not representative of an organisation; only per-normal-day workload is.

## 19. Recommendation for the next phase
1. ~~Deploy migration 004 and store assessments~~ **Done** (see *Final live integration*).
2. **Use `risk_v1.0` as a review-priority layer next to the existing XGBoost alerts, not as a replacement.**
   - Keep XGBoost's deployed 0.9271 alerts.
   - Add `risk_engine` review alerts for engine-flagged days XGBoost missed.
   - Show the contributions, coverage and incomplete states to analysts.
3. **Collect analyst reviews.** They are what activates the semantic source and gives labelled feedback for a future `risk_v1.1`.
   - Any re-tuning must be a new version, fitted on users that neither tuning nor held-out used.
   - Consider a user-level objective and a smaller-k UEBA to address scenario 3 and saturation.
4. **Next build phase.** Once 004 is live, the FastAPI layer and an analyst review workflow are the logical next step. LangGraph agents can plug into the existing `Contribution` contract later.

## Post-freeze changes (2026-12-16; `risk_v1.0` config file and hash unchanged)
- **Semantic activation gate (scoring behaviour).** A confirmed reviewed incident now enters a score only if the configuration sets `sources.semantic_reviewed.activated = true`.
  - `risk_v1.0` does not. Matches are shown to analysts as context with status `not_available`.
  - Every evaluated day had no reviews, so `risk_v1.0`'s evaluated behaviour is identical.
  - Activating this source needs a new, separately evaluated scoring version.
- **Silent-zero bug fixed.** The compact UEBA form stored in `detection_results` drops `direction` and `delta_vs_median`, and the UEBA adapter used to score it as 0.
  - It now returns `failed`, so the assessment is incomplete and never low.
  - New detections store the two fields; existing rows are unchanged.
  - Live assessments are built from a fresh `BehavioralAnalysisService.analyze(persist=False)` of each stored day, linked to the stored detection id.
  - The XGBoost score is cross-checked against the stored value: 0 mismatches locally.
  - The offline evaluation was not affected, because its signals kept the full UEBA fields.
- **Local dry run** (`seed_risk_assessments.py --backend local --repeat 2`, in memory):
  - Assessments: 671 (592 complete, 79 incomplete; 78 of the incomplete have the band withheld).
  - Bands: low 542, medium 38, high 10, critical 3.
  - Alerts: 21 XGBoost alerts scored, 3 risk_engine review alerts opened (BDV0168, BTL0226, CCL0068), and no alert status changed.
  - Run 2 created nothing new and found 0 mismatches.

## Final live integration (2026-12-16)

**Combined engine vs XGBoost alone.** The combined engine has **not demonstrated statistically clear superiority over XGBoost alone** (held-out: 54.6% vs 47.7% of suspicious days at a higher workload, 5 vs 6 of 11 insiders detected, overlapping 95% bootstrap intervals). It is deployed as a complementary review-priority layer; the XGBoost alerts remain the primary alerts.

| Item | Result (live Supabase, project `fmxmtoctobrvhunkrxkq`) |
|---|---|
| Schema 004 | 2 tables + 2 `alerts` columns present; RLS on; 3 policies; constraints and audit / immutability / creator triggers present; anon 0 grants; no service-role DELETE |
| Frozen configuration | `risk_v1.0` published once; stored `config_sha256` = `47cb176e7c66…` = frozen file; provenance stored (seed, selection date, objective, band-threshold rule, `frozen_before_heldout`); `created_by` = `service_role:aura-risk-engine` (from the session); an UPDATE is refused |
| Assessments | **671** (1:1 with the 671 stored detections): **592 complete, 79 incomplete, 0 not_assessed** |
| Band distribution | low 542, medium 37 (+1 incomplete day shown as medium), high 10, critical 3; **78 incomplete days have no band** |
| Incomplete never shown as low | 0 incomplete or not_assessed rows carry `low` (database check `ra_incomplete_not_low` + live test) |
| Alerts | **24**: the 21 XGBoost alerts are unchanged as `xgboost_threshold` alerts and now carry `risk_score` + `risk_assessment_id` + `risk_scoring_version`; **3 new `risk_engine` review alerts** (BDV0168, BTL0226, CCL0068: high/critical days XGBoost classified normal) |
| Review statuses | all 24 `open` before and after; 0 status changes; re-linking an alert to another assessment and a wrong `risk_score` are both refused by the database |
| Idempotency | second full pass: created 0, existing 671, review alerts 0, attachments 0 (24 already scored), mismatches 0, XGBoost score differences vs stored detections 0; every table count identical, audit log unchanged at 1,461 rows |
| Available to analysts | each row carries `daily_score`, `accumulated_score`, `risk_band`, `assessment_status`, `coverage`, `contributions` (xgboost, ueba, isolation_forest at weight 0, semantic_reviewed `not_available`), `corroboration`, `temporal` (decayed prior, elapsed days, half-life, evidence added, reset), `supporting_evidence`, `data_quality_warnings` and all versions; the band basis (`accumulated`) is on the immutable `risk_v1.0` configuration the row references |
| Semantic reviewed-incident source | available but **inactive** (`activated` absent in `risk_v1.0`); it will not switch on when reviews appear; activating it needs a new, separately evaluated scoring version |
| Storage | 48.5 MB total via `aura_storage_usage()`; `risk_assessments` 2.9 MB, `risk_scoring_config` 48 KB |
| Latency | 1,898 ms per live assessment (analysis re-run + network); 2.6 ms engine-only; 3.9 s to read all 671 assessments |
| Tests | live risk tests **5/5 pass**; risk suites 58 pass / 0 fail / 0 blocked; 11 identity-based authorization tests still **deferred** |

Pass 1 log: `reports/risk_seed_supabase_pass1.log` (the first live pass created the 671 assessments and 3 review alerts; its JSON summary was not written because the session ended during the original pass 2). Idempotency pass: `reports/risk_seed_supabase.log` and `reports/risk_seed_supabase.json`.
