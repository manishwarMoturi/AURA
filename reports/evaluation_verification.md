# Task 1 — Evaluation Deliverable Verification

No models were retrained and no deployed thresholds were changed to
produce this report. All numbers come from `scripts/verify_evaluation.py`,
which reuses the already-trained Random Forest, XGBoost and Isolation
Forest models and the already-prepared train/validation/test splits.
Full machine-readable detail: `reports/evaluation_verification.json`.

## 1. Was supervised CV user-grouped? — No. Here is the impact.

`train_random_forest.py` and `train_xgboost.py` used plain
`StratifiedKFold` for the 3-fold hyperparameter-search CV. This does
**not** group by user, so a user's other-day rows could appear in both
the training fold and the validation fold of a single CV iteration —
an internal-CV leakage risk, separate from (and not fixed by) the
confirmed user-disjoint train/validation/test split used for every
other number in `model_evaluation_report.md`.

A diagnostic re-estimate using **the same already-chosen
hyperparameters**, under `StratifiedGroupKFold` (grouped by user):

| Model | Original CV AP (row-level) | Grouped CV AP (diagnostic) | Gap |
|---|---|---|---|
| Random Forest | 0.1926 | 0.1043 | +0.0883 |
| XGBoost | 0.4777 | 0.3401 | +0.1376 |

**The original CV scores used to pick hyperparameters were
optimistic** — roughly halved for Random Forest, and about 29% lower
in relative terms for XGBoost once grouped properly. This means the
hyperparameter *selection* step had a biased signal. It does **not**
mean the headline test-set numbers in `model_evaluation_report.md`
(ROC-AUC 0.905 / PR-AUC 0.469 for XGBoost) are inflated — those come
from scoring the final model on the test split, which is genuinely
user-disjoint from train, independent of this CV issue. The risk is
narrower: different (possibly better, possibly worse) hyperparameters
might have been selected under proper grouping. Given the magnitude of
the gap, especially for Random Forest, this is worth a real rerun with
`StratifiedGroupKFold` in the grid search before treating either
model's hyperparameters as final — flagged here, not silently fixed,
per the instruction not to retrain unnecessarily.

## 2. Additional threshold policies (validation-tuned, applied to test)

Previously only default (0.5), ~1% FPR and ~5% FPR were reported.
Added: ~0.1% FPR, ~0.5% FPR, and the threshold maximizing validation F1.
**None of these change the deployed operating threshold** — they are
reported as additional reference points.

| Model | Policy | Threshold | Val F1 | Test precision | Test recall | Test F1 |
|---|---|---|---|---|---|---|
| Random Forest | 0.1% FPR | 0.9682 | 0.0828 | 0.4273 | 0.2117 | 0.2831 |
| Random Forest | 0.5% FPR | 0.9555 | 0.0806 | 0.1495 | 0.3468 | 0.2090 |
| Random Forest | max val F1 | 0.9719 | 0.1057 | 0.7037 | 0.1712 | 0.2754 |
| XGBoost | 0.1% FPR | 0.9789 | 0.3342 | 0.5050 | 0.4595 | **0.4811** |
| XGBoost | 0.5% FPR | 0.9572 | 0.1576 | 0.2303 | 0.5135 | 0.3180 |
| XGBoost | max val F1 | 0.9894 | 0.4240 | 0.7155 | 0.3739 | **0.4911** |

**Notable finding**: XGBoost's deployed ~1%-FPR policy (reported
earlier as test F1 0.1828) is far from the best F1 achievable. The
`0.1% FPR` and `max val F1` policies both roughly **2.6×** that F1
(0.48–0.49), trading some recall for much higher precision (0.50–0.72
vs. 0.107). This is reported as a finding for AURA's operators to
weigh — per instruction, the deployed threshold was **not** changed
here.

## 3. Unseen-feature-vector robustness

Checked: (a) values 5× beyond the observed training maximum on every
feature, (b) the all-zero vector, (c) a randomly sampled in-range
feature combination verified absent from the training set, (d)
negative values (never produced by real data, but the raw model layer
— not `inference.py`'s validator — was checked for robustness anyway).

- **No crashes** on any of the four cases, for any of the three models.
- Random Forest and XGBoost scores stayed finite and within `[0, 1]`
  in every case, including the extreme-high and negative-value cases.
- Random Forest and XGBoost gave the **identical score** for
  `all_zero` and `negative_values` — expected tree-model behavior
  when no learned split threshold falls below zero for these
  features, not a bug.
- The novel in-range combination produced very different scores across
  models (RF 0.31, XGBoost ~0.00008) — a reminder that "unseen" does
  not mean "agreement between models"; each model's decision surface
  differs even within the training feature ranges.
- Isolation Forest's anomaly score is unbounded by design (not a
  probability), so no `[0, 1]` check was applied to it.

Full input vectors and per-model results are in
`evaluation_verification.json` under `unseen_feature_vector_robustness`.

## 4. Isolation Forest's complementary performance on XGBoost's misses

At each model's already-deployed ~1%-FPR threshold:

- XGBoost has **82 false negatives** on the test set.
- Isolation Forest independently flags **26 of those 82 (31.7%)**.
- A simple logical-OR of both flags (XGBoost **or** Isolation Forest)
  raises recall from **0.631 → 0.748**, but more than doubles the
  false-positive rate (**0.0076 → 0.0183**).

This confirms Isolation Forest is not redundant with XGBoost — it
catches a meaningfully different subset of suspicious records — but
the FPR cost of combining them naively is real. No combined score or
OR-gate was deployed; this is reported as a finding for future
decision-making, consistent with "keep scores separate."

## Addendum — Task 5 verification (later phase): was the F1=0.49 figure measured on validation or test?

**Confirmed: `test`.** The `max_val_f1` policy in §2 above selects its
threshold (0.9894) by maximizing F1 **on the validation split**
(val_f1 = 0.4240 at that threshold). The **0.4911** figure reported
elsewhere as "XGBoost's F1 can reach ~0.49" is that same
validation-chosen threshold's **test-split** F1 — i.e. threshold
selection was validation-only, and the headline number quoted is a
genuine held-out test metric, not a validation metric mistaken for one.

`scripts/inference.py` was re-checked and still reads its deployed
operating threshold from `evaluation_results.json`'s `fpr_1pct` entry
(0.9271 for XGBoost) — **unaffected by this analysis**. No threshold
was changed as a result of this finding, per instruction.

## Summary of required follow-up (not performed here, by design)

- Rerun the Random Forest / XGBoost hyperparameter grid search with
  `StratifiedGroupKFold` before treating either model's current
  hyperparameters as final, given the CV optimism found in §1.
- Decide deliberately among the threshold policies in §2 rather than
  defaulting to the ~1%-FPR point used in the original report.
