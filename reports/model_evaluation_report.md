# AURA Tabular Insider-Threat Models — Evaluation Report

## 1. Background

CERT-SLM-v1 (the custom transformer checkpoint) was probed earlier and
found to have no accessible discriminative signal for insider-threat
classification under any of 8 text serializations tried
(`serialization_report.md`). Per approval, it has been **retained but
not used**, and replaced for this task by three lightweight tabular
models trained directly on `mdhuzaifa12/CERT-SLM-Dataset-v1`'s 15
behavioral features: **Random Forest**, **XGBoost**, and
**Isolation Forest**.

## 2. Dataset

See `reports/dataset_analysis.md` and `reports/dataset_inspection.json`
for full detail. Summary:

- 721,303 train / 154,801 validation / 154,303 test records.
- 2,100 / 450 / 450 unique users — **confirmed 0 user overlap across
  all three splits** (validates the provider's user-disjoint claim).
- No missing values, no fully duplicate rows in any split.
- Extreme class imbalance: suspicious rate 0.145% (train), 0.116%
  (validation), 0.144% (test).
- 15 behavioral features used, in original order: `logon_count,
  logoff_count, after_hours_logon, weekend_logon, distinct_pcs,
  usb_connect, usb_disconnect, usb_connect_after_hours, http_visits,
  http_after_hours, http_job_sites, http_leak_sites,
  http_cloud_storage, day_of_week, is_weekend`.
- `user`, `date`, `scenario` excluded from model input (retained
  separately for traceability and the per-scenario breakdown below).
- The provided splits are **user-disjoint, not time-disjoint** (date
  ranges overlap across splits). This is the correct leakage guard
  for this dataset — a chronological split was not substituted because
  it is not how the provider split the data, and re-splitting by hand
  would have broken reproducibility against the published splits.

## 3. Models trained

| Model | Role | Trained on | Hyperparameter search |
|---|---|---|---|
| Random Forest | Supervised baseline | Full train split, `class_weight="balanced_subsample"` | 3-fold CV, 4 combos, scored by average precision |
| XGBoost | Primary supervised candidate | Full train split, `scale_pos_weight=687.27` | 3-fold CV, 4 combos, scored by average precision |
| Isolation Forest | Unsupervised anomaly detector | **Normal-only** train rows (720,255 rows); validation labels used only to pick among 3 candidate configs, never for fitting | 3 candidate configs |

Best hyperparameters found:
- Random Forest: `max_depth=10, n_estimators=150` (CV avg precision 0.1926)
- XGBoost: `max_depth=4, n_estimators=300` (CV avg precision 0.4777)
- Isolation Forest: `n_estimators=200, max_samples=1024, contamination="auto"` (validation AP 0.0023)

Training times: RF 435.8s, XGBoost 116.9s, Isolation Forest ≤18.5s per
config — all CPU-only, within the 16 GB RAM budget.

## 4. Always-normal baseline

| Split | Accuracy | Precision | Recall |
|---|---|---|---|
| Validation | 0.99884 | 0 | 0 |
| Test | 0.99856 | 0 | 0 |

This demonstrates why accuracy alone is meaningless here: a model that
flags nothing achieves >99.8% accuracy while catching zero suspicious
activity.

## 5. Test-set results by threshold policy

Thresholds were tuned on the **validation split only**; the same
threshold values were then applied, unchanged, to the test split.

### Random Forest

| Policy | Threshold | Precision | Recall | F1 | FPR | Balanced acc. |
|---|---|---|---|---|---|---|
| default 0.5 | 0.5000 | 0.0206 | 0.7387 | 0.0401 | 0.0505 | 0.8441 |
| ~1% FPR | 0.9302 | 0.0883 | 0.5180 | 0.1509 | 0.0077 | 0.7552 |
| ~5% FPR | 0.5256 | 0.0220 | 0.7342 | 0.0428 | 0.0470 | 0.8436 |

Overall test ROC-AUC = **0.9019**, PR-AUC = **0.2400**.

### XGBoost

| Policy | Threshold | Precision | Recall | F1 | FPR | Balanced acc. |
|---|---|---|---|---|---|---|
| default 0.5 | 0.5000 | 0.0259 | 0.7883 | 0.0502 | 0.0426 | 0.8728 |
| ~1% FPR | 0.9271 | 0.1069 | 0.6306 | 0.1828 | 0.0076 | 0.8115 |
| ~5% FPR | 0.4102 | 0.0213 | 0.7928 | 0.0414 | 0.0526 | 0.8701 |

Overall test ROC-AUC = **0.9046**, PR-AUC = **0.4691**.

### Isolation Forest

| Policy | Threshold | Precision | Recall | F1 | FPR | Balanced acc. |
|---|---|---|---|---|---|---|
| default 0.5 | 0.5000 | 0.0045 | 0.2658 | 0.0088 | 0.0853 | 0.5902 |
| ~1% FPR | 0.6498 | 0.0160 | 0.1216 | 0.0283 | 0.0108 | 0.5554 |
| ~5% FPR | 0.5567 | 0.0062 | 0.2027 | 0.0121 | 0.0465 | 0.5781 |

Overall test ROC-AUC = **0.8164**, PR-AUC = **0.0074** (barely above
the ~0.0014 random baseline at this suspicious rate).

Full numbers, confusion matrices and per-sample inference latency are
in `reports/evaluation_results.json` and `reports/model_comparison.csv`.

## 6. Per-scenario breakdown (test set, ~1% FPR threshold)

| Scenario | n records | n suspicious | XGBoost recall | Isolation Forest recall |
|---|---|---|---|---|
| 0 (normal) | 154,081 | 0 | — | — |
| 1 | 12 | 12 | 0.667 | 0.083 |
| 2 | 202 | 202 | 0.653 | 0.104 |
| 3 | 8 | 8 | 0.000 | 0.625 |

Scenario 3 has only 8 records in the entire test split — this cell is
too small to draw a reliable conclusion from; it is reported for
completeness, not as a generalizable finding. XGBoost clearly
outperforms Isolation Forest on the two scenarios with enough samples
to trust (1 and 2); scenario 3's reversal is plausibly noise given the
tiny sample.

## 7. Explainability (Phase 5)

SHAP (TreeExplainer) on a bounded 300-row test sample. Full detail in
`reports/explainability.json`.

**Random Forest — top 5 by mean |SHAP|:** `usb_connect` (0.149),
`usb_disconnect` (0.127), `after_hours_logon` (0.075),
`http_job_sites` (0.032), `http_visits` (0.027).

**XGBoost — top 5 by mean |SHAP|:** `usb_connect` (1.238),
`after_hours_logon` (1.175), `http_visits` (1.154),
`usb_disconnect` (0.693), `http_after_hours` (0.405).

Both models converge on USB activity and after-hours logon as the
dominant signal, which is consistent with the CERT scenario
descriptions (USB exfiltration, off-hours access). Isolation Forest
was explained with a simpler z-score-from-normal-mean method (not
SHAP, since it is not a standard SHAP TreeExplainer target), recorded
in `explainability.json`.

**These are statistical attributions of what moved a model's score,
not evidence of intent or verified wrongdoing**, and must not be used
as the sole basis for any employment or disciplinary decision.

## 8. Inference module (Phase 7)

`scripts/inference.py` (`TabularInferenceEngine`) loads all three
models once, validates that every required feature is present and
numeric (rejecting missing, non-numeric, NaN or infinite input with
`InvalidFeatureInput`), and returns supervised scores (RF, XGBoost)
and the unsupervised anomaly score (Isolation Forest) **kept separate,
not combined into one risk score**, plus a top-5 SHAP feature
explanation and per-call inference latency (~0.08s/call, dominated by
SHAP; the raw model scoring itself is sub-millisecond).

`scripts/test_tabular_models.py` exercised it against real held-out
normal and suspicious test records and against three invalid-input
cases (missing feature, non-numeric value, NaN) — all three were
correctly rejected.

## 9. Model comparison summary

| Model | ROC-AUC | PR-AUC | Recall @ ~1% FPR | Precision @ ~1% FPR | Size | Role |
|---|---|---|---|---|---|---|
| Random Forest | 0.902 | 0.240 | 0.518 | 0.088 | 4.93 MB | Secondary supervised model |
| **XGBoost** | **0.905** | **0.469** | **0.631** | **0.107** | 0.60 MB | **Primary supervised classifier** |
| Isolation Forest | 0.816 | 0.007 | 0.122 | 0.016 | 4.06 MB | Weak, supplementary signal only |

## 10. Recommendation

**Use XGBoost as the primary supervised insider-threat classifier for
AURA.** It has the best PR-AUC by a wide margin (0.469 vs. 0.240 for
Random Forest — roughly double, which matters far more than ROC-AUC
here given the extreme imbalance), the best recall and precision at
the same ~1% false-positive-rate operating point, the smallest model
file, and the fastest training time. Random Forest is a reasonable
secondary/ensemble-diversity model if a second supervised opinion is
wanted, but does not outperform XGBoost on any evaluated axis.

**Isolation Forest should not be relied on as a primary detector.**
Its ROC-AUC (0.816) shows it captures *some* real structure — better
than random — but its PR-AUC (0.007) is barely above the ~0.0014
baseline implied by this imbalance, meaning its highest-ranked
"anomalies" are only weakly enriched for actual suspicious records.
It may still have some value as a loosely coupled, separate signal
(e.g., for triage ordering or flagging behavior changes the supervised
model wasn't trained to recognize), but it should not gate any
automated action on its own.

**Before any backend integration:**
1. Evaluate XGBoost on a genuinely separate held-out dataset (not
   derived from the same CERT r4.2-style source data this HF dataset
   was reconstructed from) to check for generalization beyond this
   specific corpus.
2. Investigate potential overlap between this dataset and whatever
   data CERT-SLM-v1 — or any other prior model in this project — may
   have already been exposed to, since `mdhuzaifa12/CERT-SLM-Dataset-v1`
   is itself a reconstruction from two other published repositories
   (`Aslam10/Group_2_CERT_Dataset`, `mdhuzaifa12/Group_2_CERT_Dataset`)
   whose relationship to CERT-SLM-v1's original training data is
   undocumented.
3. Decide on an operating threshold deliberately: the ~1% FPR point
   used throughout this report is one reasonable choice, but AURA's
   actual tolerance for false positives (each one is a real employee
   flagged) vs. missed detections should set the threshold, not this
   report.

## 11. Limitations

- **Extreme class imbalance**: real-world suspicious rate is
  ~0.14%. All metrics reported — especially precision — should be
  read with this in mind; even a precision of ~0.10 at a reasonable
  recall is actually a large enrichment over the base rate (~70×), but
  it still means roughly 9 of every 10 flags are false positives at
  this threshold.
- **Synthetic/reconstructed dataset**: this is a reconstructed,
  user-disjoint version of CERT r4.2-style synthetic insider-threat
  data, not a confirmed match to CERT-SLM-v1's original training
  distribution or to real organizational data AURA will eventually see.
  Strong performance here is not proof of real-world performance.
- **No email or file-transfer features exist in this dataset.** The
  15 features used are limited to logon/USB/HTTP behavior and day-of-week
  flags; any claim that this model covers email exfiltration or file
  copy behavior would be false, because those signals are absent from
  this data entirely.
- **Potential leakage caveats documented, not eliminated**: user-level
  disjointness across splits is confirmed (0 overlap), but ~16% of
  validation/test rows share an exact feature+label tuple with some
  training row — expected given only 15 low-cardinality integer
  features and not itself proof of leakage, but worth knowing before
  over-trusting absolute metric values.
- **Small suspicious counts in some scenarios** (scenario 1: 12 test
  records, scenario 3: 8 test records) make per-scenario recall
  numbers noisy; they are reported for transparency, not as robust
  per-scenario conclusions.
- **Explainability is not causal or legal evidence.** SHAP values and
  feature importances reflect model sensitivity to inputs, not
  confirmed malicious intent, and were explicitly not used that way
  anywhere in this pipeline.
- No frontend or backend/API integration has been implemented, per
  the stated constraints. No autonomous employment or disciplinary
  decision logic exists anywhere in this code.
