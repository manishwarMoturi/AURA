# AURA risk scoring: offline evaluation population (Phase 6, Task 2)

Produced by `scripts/prepare_risk_evaluation.py` (stages `extract` and `signals`). The data is in `data/processed/risk_eval/`. **Nothing here was uploaded to Supabase.**

## Population

| Partition | Source (HF split) | Users selected | Insiders | Normal users | Users with ≥1 active day | Active user-days | Suspicious days | Normal-user days |
|---|---|---|---|---|---|---|---|---|
| tuning | validation | 146 | 10 | 136 | 141 | 9,491 | 180 | 8,842 |
| held-out | test | 148 | 11 | 137 | 145 | 10,289 | 218 | 9,581 |
| in-sample | train | 76 | 49 | 27 | 73 | 4,916 | 966 | 1,641 |
| **total** | | **370** | **70** | **300** | **359** | **24,696** | **1,364** | 20,064 |

- **All 70 identified r4.2 insiders are included.** Normal users are every non-insider of the validation (136) and test (137) splits, plus 27 seeded train users, for 300 in total.
- **Partitions are user-disjoint.** They follow the HF split, and no employee appears in two partitions.
  - XGBoost was trained on the HF *train* users, so their scores are in-sample and optimistic. They are reported separately and never used for selection or headline claims.
  - Stratifying by scenario was not possible beyond what the HF split provides. Tuning has scenarios 1/2/3 = 5/4/1 users; held-out has 2/5/4.
- **Windows:**
  - Insiders: from 60 days before their first incident day to 14 days after the last, clamped to the data range.
  - Normal users: a randomly chosen insider window of the same partition (seed 42), so both groups cover the same calendar periods.
- **Users without an active day:** 11 of the 370 have no activity in their window and contribute no rows.

## Processing and resources

- **Raw logs:**
  - logon, device, file and email were read in chunks of 1M, 1M, 200k and 500k rows.
  - http.csv (14.5 GB, 28.4M rows) was **streamed once**, keeping 2.14M rows for the 370 users. That took 377 s, with **peak RSS 3.17 GB**, at the ~3 GB target.
  - Extraction took 1,250 s in total.
- **Features:** daily features use the same validated code as earlier phases (`raw_cert_r4.2_fx_v1.1_wh07-20`). All five streams are observed in the complete raw logs, so missing-stream flags are `complete`.
- **UEBA:** computed in 4 worker processes (468 s), using only up to 90 strictly earlier days per user. 1,734 days are cold-start (`insufficient_history`).
- **Models:** XGBoost and Isolation Forest scores come from the unchanged models, with the XGBoost threshold still at **0.927122175693512**.
- **Ground truth:** stored only in `ground_truth_eval_only.parquet` and joined only inside the evaluation script to compute metrics. It is never an engine input. No ground-truth day is missing from the signals.

## Sampling effect: read before using any precision number

The population is **enriched**: 70 insiders among 370 users, against 70 among 1,000 in r4.2, and every insider window is included. Precision and alert counts per insider therefore look far better than an organisation would see.

- **Workload is reported per 1,000 normal-user days.** It is measured only on users who are not insiders, so enrichment does not affect it.
- **Alerts on insiders' non-incident days are reported separately.** They include the days just after an incident, when accumulated risk is still high.
