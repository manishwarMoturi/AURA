# Persistent Behavioral Memory: Report

Code: `backend/services/statistical_memory.py`, `backend/services/baseline_service.py`, `backend/database/repositories.py`
Tests: `scripts/test_behavioral_memory.py` → `reports/test_results_behavioral_memory.json` (**18/18 pass**)

## 1. Data used (bounded CERT r4.2 subset)

Built by `scripts/prepare_ueba_subset.py` from the **complete raw r4.2 logs**. Output is in `data/processed/ueba_subset/`.

| Item | Value |
|---|---|
| Employees | 16 = 4 known insiders (BTL0226 and BDV0168 from scenario 1, CCL0068 from scenario 2, BBS0039 from scenario 3) + 12 users with no insider record |
| Selection | All 16 come from the HF **test/validation** splits, so the existing XGBoost model was never trained on them |
| Window | 60 consecutive calendar days each = **960 user-days** (671 with activity) |
| Insider windows | Start 44 days before the first ground-truth suspicious day, so a full 30-day baseline exists before each incident |
| Raw rows scanned | logon 854,859 · device 405,380 · file 445,581 · email 2,629,979 · **http 28,434,423** (14.5 GB, streamed with pyarrow and never loaded whole) |
| Runtime / memory | 75 s total. http scan 50 s; **peak RSS 2.9 GB** during the pyarrow stream (64 MB blocks, multithreaded); 177 MB at the end |
| Features | The 15 model features reuse the previously validated `compute_features_for_day` (07:00–20:00 working hours). The three imperfect HTTP mappings are unchanged and still flagged: `http_after_hours` 73.1%, `http_job_sites` 60.8%, `http_cloud_storage` 85.4% exact match |
| Evidence | Email: count, recipients, external recipients, attachments, size, after-hours, previously unseen external domains (history strictly before the day). File: removable-media copies, after-hours copies, extension counts. Metadata only. |
| Ground truth | `ground_truth_eval_only.parquet` (57 days, 28 inside the analysed windows with activity). Never joined into features and never written to the database. |

Only aggregates and **capped event-ID references** are stored: at most 20 original CERT IDs per stream per day. The raw CERT data stays out of the database.

## 2. Design

**Windows:** 7, 14, 30 and 90 days. **Scopes:** `all`, plus `weekday` / `weekend` (matching the evaluated day) for windows of 14 days or more. Each evaluated day therefore gets 7 baselines.

**Statistics per metric (21 metrics: 13 model features + 6 email + 2 file):** n, mean, std (ddof=1), median, MAD × 1.4826, p90, min, max, zero fraction, non-zero days, and a least-squares trend slope with direction (needs ≥ 5 points and non-zero variance).

### Leakage protection (defence in depth)

1. The repository query uses an **exclusive** upper bound: `activity_date < D`.
2. `StatisticalMemory.history_view` drops any row dated ≥ D and counts it (`dropped_current_or_future_rows`).
3. Database `CHECK (history_end < baseline_date)`. A local mirror of the check rejects such rows before any network call.

### Missing vs zero

- Every metric is tied to its source stream.
- If `data_completeness[stream]` is false, that day's value is **NULL**. It is excluded and counted in `n_missing_stream_days`.
- A day whose stream *was* ingested but has no events is a **genuine zero**.
- XGBoost isn't scored when logon, device or http is missing, and values are never imputed.

### Cold start and minimum history

- Defaults are `{7: 4, 14: 7, 30: 10, 90: 20}` observations, and 4 for the weekend scope. All are configurable through `MemoryConfig`.
- Below the minimum, status is `insufficient_history` and **no statistics are stored**. The database `CHECK` forbids statistics on such rows.
- Zero variance is reported as `zero_variance`. Nothing ever divides by it.

## 3. Results on CERT r4.2 records (LocalRepository backend)

| Metric | Value |
|---|---|
| `daily_activity_features` rows | 960 |
| `behavioral_baselines` rows | **6,720** (5,280 `ok`, 1,440 `insufficient_history`) |
| Baseline build latency | 46 ms per employee-day (7 baselines × 21 metrics) |
| Bulk baseline generation | 6,720 rows in 74 s |

| Test (CERT records) | Result |
|---|---|
| Baselines from the repository equal a full-history recomputation, and every `history_end` is before its day | pass |
| Rewriting the evaluated day **and every later day** to 999 leaves that day's baseline unchanged (BTL0226) | pass |
| Re-ingesting the same days twice creates no duplicate rows | pass |
| Each employee's first ingested day is a cold start with no statistics (16/16) | pass |
| Each employee has an `ok` 30-day baseline after 20 days (16/16) | pass |
| Real zero-variance metric baselines occur and are labelled | pass |
| http not ingested for 10 real days: stored as NULL, `partial`, and excluded (http n = logon n − 10) | pass |

The 10 synthetic unit tests cover the window bounds, exact numpy equality for mean/std/median/MAD, trend detection, configurable minimums, stratified scopes and rejection of leaking rows. All pass.

## 4. Storage

| Table | Rows | Local JSON payload |
|---|---|---|
| behavioral_baselines | 6,720 | 35.4 MB (~5.3 KB/row) |
| detection_results | 671 | 2.5 MB |
| behavioral_memory | 960 | 2.3 MB (384 × 4 B per vector, as in pgvector) |
| daily_activity_features | 960 | 1.6 MB |
| other | | 0.2 MB |
| **Total** | | **42 MB** (payload only; Postgres overhead and indexes not included) |

**Scaling concern:** persisting all 7 baselines for every day costs ~37 KB per user-day. At 1,000 employees for one year that is ~13 GB, well above the Supabase free tier (500 MB). Options for later, none applied yet:

- persist only the baseline actually used by UEBA (30-day, matching day type);
- persist only for analysed days;
- or recompute on demand and keep a retention window.

The real Postgres size will be measurable with `aura_storage_usage()` once the schema is applied.

## 5. Limitations

- All CERT-record tests ran against the **LocalRepository** (same keys and checks as the SQL, which was itself validated on PostgreSQL 17). The Supabase schema isn't applied yet, so live round trips are *blocked* rather than passed.
- 60-day windows mean the 90-day baselines never reach their 20-observation minimum on weekdays until about day 28, and they are never full-length. **A "90-day" baseline in this subset covers at most 59 prior days.** Each baseline row records its real `n_observations`, `history_start` and `history_end`, and the database rejects `n_observations > window_days` (`bb_obs_within_window`). Read the window label as the maximum look-back, not as the amount of history behind it.
- Revision 2: baselines carry `feature_extraction_version`, are keyed by it, and `BaselineService` refuses histories that mix versions (Task 1.3).
- CERT r4.2 is synthetic and shares provenance with the model's training data.
