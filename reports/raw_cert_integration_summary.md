# Raw CERT r4.2 Integration — Phase Summary & Final Recommendation

This phase picks up after the full raw CERT r4.2 dataset
(`datasets/r4.2/{logon,device,http,email,file,psychometric}.csv`,
`LDAP/`, 14.5 GB `http.csv`) was downloaded and extracted. All work
below reuses the pipeline built in the prior phase
(`scripts/normalize_events.py`, `extract_daily_features.py`,
`extract_email_features.py`, `extract_file_features.py`,
`inference.py`) — nothing was rebuilt from scratch.

## Task 1 — Dataset verification

| File | Rows | Size | Verified |
|---|---|---|---|
| `logon.csv` | 854,860 | 58.5 MB | header `id,date,user,pc,activity`; 1,000 users |
| `device.csv` | 405,381 | 29.0 MB | header `id,date,user,pc,activity` |
| `file.csv` | 445,582 | 193 MB | header `id,date,user,pc,filename,content` |
| `email.csv` | 2,629,980 | 1.36 GB | header `id,date,user,pc,to,cc,bcc,from,size,attachments,content` |
| `http.csv` | 28,434,424 | 14.5 GB | header `id,date,user,pc,url,content` |
| `psychometric.csv` | 1,000 | 44.7 KB | Big-5 scores, not used (would leak latent traits) |
| `LDAP/` | 18 monthly files | ~2.5 MB | org-chart snapshots, 2009-12 to 2011-05 |

Disk: 119 GB free — no concern. These are confirmed to be **complete
activity logs** (every logon/device/http/email/file event for 1,000
users across the full date range), structurally distinct from
`datasets/answers/r4.2-*/` (flagged-event-only excerpts for 70 known
insiders, confirmed in the prior phase).

## Task 2 — Feature extraction validation

**Critical finding**: the HF dataset's 3,000 unique users are **3× r4.2's own 1,000-user population** —
only 148/450 (33%) of HF test-split users exist in this raw release.
`CERT-SLM-Dataset-v1` blends multiple CERT releases; only r4.2 is
available locally. Validation below is restricted to the users
confirmed present in r4.2, and is not claimed to generalize to the
other ~two-thirds.

130 real user-days (80 normal + 50 known-suspicious) were extracted
from the complete raw logs and compared **row-for-row** against the
corresponding HF feature values (not population averages):

| Result | Features |
|---|---|
| **100% exact match** | `logon_count`, `logoff_count`, `weekend_logon`, `distinct_pcs`, `usb_connect`, `usb_disconnect`, `http_visits`, `http_leak_sites`, `day_of_week`, `is_weekend` (10/15) |
| **96.9% exact match** | `after_hours_logon`, `usb_connect_after_hours` — fixed in this phase by correcting the working-hour assumption from 08:00–17:00 to **07:00–20:00**, diagnosed from 5 real mismatched timestamps (never from suspicious/normal labels) |
| **73.1% exact match** | `http_after_hours` — improved (19%→73%) by the same boundary fix, not fully resolved; http may use a slightly different boundary than logon/device |
| **60.8% / 85.4% exact match** | `http_job_sites` / `http_cloud_storage` — root cause identified (URL paths are frequently ROT13-scrambled; generic keyword substrings both over- and under-match), not resolved — no evidence a clean fix exists without the original domain-category table |

Full detail: `reports/raw_feature_validation_summary.json`,
`reports/raw_feature_validation_detail.csv`, addendum in
`reports/feature_mapping.md` §4b.

No feature definition was tuned against held-out suspicious/normal
labels — the working-hour fix was diagnosed from the feature's own
recorded count value on specific timestamps, independent of label.

## Task 3 — Email/file evidence validation

Validated against the complete raw `email.csv` (29,736 real events)
and `file.csv` (200 real events) for 15 target users, with
`previously_unseen_recipient_domains` computed strictly from
prior-day history only (chronologically ordered, running per-user
set). One correction: `readme.txt` confirms every `file.csv` row is
*by definition* a removable-media file copy, superseding the
"near-a-device-Connect" heuristic used on the sparse answer-file data
in the prior phase. Still kept separate from the 15-feature model.
Detail: `reports/evidence_extraction_raw_validation.json`.

## Task 4 — Strengthened input validation

`TabularInferenceEngine.validate_features` (`scripts/inference.py`)
now rejects: negative counts, fractional count values, `day_of_week`
outside 0–6, `is_weekend` outside {0,1}, plus the pre-existing
NaN/Inf/non-numeric checks. 17/17 tests pass
(`scripts/test_input_validation.py`,
`reports/input_validation_test_results.json`). The
missing-stream-vs-zero-activity distinction was shown to be
unrepresentable at the inference-input layer (both cases are
legitimately the integer 0 once aggregated) and was instead
demonstrated empirically at the extraction layer: all 21 "no raw rows
found" cases in the first Task-2 trial traced to users entirely
absent from r4.2 (not idle real users — their HF rows show genuine
nonzero activity).

## Task 5 — Evaluation finding verification

Confirmed: the F1 = 0.4911 figure is a **test**-split metric, at a
threshold selected purely by maximizing F1 on **validation** data
(val F1 = 0.4240). `scripts/inference.py`'s deployed threshold is
unchanged (`fpr_1pct`, 0.9271) — this was a reporting clarification,
not a threshold change. Addendum appended to
`reports/evaluation_verification.md`.

## Task 6 — End-to-end pipeline test

All 130 real raw-extracted user-days ran through the unmodified
inference engine with zero input-validation errors:

- **XGBoost flag rate on true-normal days: 0.0%** (0/80)
- **XGBoost flag rate on true-suspicious days: 58.0%** (29/50)
- This closely tracks the model's own documented test-set recall at
  the same threshold (63.1% on the full ~154k-row test split) — the
  small gap is consistent with noise from the still-imperfect
  `http_after_hours`/`http_job_sites`/`http_cloud_storage` features.
- Performance: engine load 2.1s, 130 predictions in 21.0s
  (161.7ms/prediction, SHAP-dominated), process RSS 239MB→283MB —
  comfortably within the 16GB CPU budget.
- Email evidence attached for 7/130 user-days (overlap with the
  separate Task 3 sample); file evidence 0/130 (sparse by nature —
  only 200 real file events exist across 15 users).
- **Reminder, per instruction**: these raw user-days are, by sample
  construction, the same rows already inside the HF training data.
  This is a pipeline-mechanics and feature-compatibility test, not
  independent external validation of model generalization.

Full detail: `reports/detection_pipeline_results_raw.json`.

## Task 7 — Final recommendation: **B**

> **B. The existing XGBoost model can be reused for the prototype,
> with explicitly documented compatibility limitations.**

Reasoning:
- **Not A** ("verified feature extraction"): 3 of 15 features
  (`http_after_hours`, `http_job_sites`, `http_cloud_storage`) are
  demonstrably imperfect (61–85% exact match), with identified but
  unresolved root causes. Calling extraction fully "verified" would
  overstate this.
- **Not C** (retrain): unnecessary. 10/15 features are exact, 2 more
  are 97% exact after one real bug fix, and the end-to-end detection
  behavior on real raw-extracted features (0% FP / 58% recall) closely
  matches the model's own known test performance — there is no
  evidence the model itself is broken or needs retraining; the
  remaining gap is in 3 specific feature-extraction heuristics, not
  the model.
- **B fits**: the pipeline is usable for a prototype today, provided
  the limitations are carried forward explicitly: (1) only ~1/3 of
  the HF dataset's user population can even be checked against this
  raw release — the rest is unverified by construction, not just by
  omission; (2) the 3 URL/category-dependent features should be
  treated as approximate, not authoritative, until a better
  categorization source is found; (3) no model retraining or
  threshold change was made or is recommended based on this analysis.

No model was retrained. No deployed threshold was changed. MiniLM,
CERT-SLM-v1, the trained tabular models, both datasets directories,
and both virtual environments are all unmodified except for the
single documented bug fix (working-hour boundary) in
`extract_daily_features.py`'s own feature-extraction logic — the
model files themselves were never touched.
