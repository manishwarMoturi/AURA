# Controlled offline feedback learning: simulated-feedback experiments

**Phase 9b, Parts D and E.** All of this ran offline. Nothing was written to Supabase or to any operational table, and no candidate configuration was inserted, approved or activated. risk_v1.0 is byte-for-byte unchanged.

## Result in one paragraph

Feedback learning was implemented and run end to end: 3 noise models × 4 noise levels × 5 seeds = 60 runs. **No run produced a candidate that passed the acceptance guard.** In every run the frozen risk_v1.0 configuration was retained. This is a negative result, and we report it as one.

The guard was right to refuse. When the guard is ignored and we simply take whichever candidate the feedback scored highest (the "argmax"), that candidate differs from the baseline in 24 of 60 runs. It is worse on held-out data in 7 of those runs, sometimes badly (F1 0.08–0.165 against 0.610). It is better in 14 runs, by at most +0.065 F1.

With perfect tuning labels, the best grid point would reach held-out F1 0.645. Simulated feedback could not distinguish that modest gain from noise. The main reason is variance from the 3% non-alert audit sample.

## 1. Setup (fixed before any run)

The policy lives in code: `backend/services/feedback/learning.py`, `LearningPolicy`, version `feedback_learning_v1`. Each run records it in `candidate_evaluation_results.json`.

| Item | Value |
|---|---|
| Eligibility policy | `feedback_eligibility_v1`, the same code as analytics and retrieval. One sample per employee-day. NMI, conflicting, outstanding, partially reviewed and unreviewed days are excluded. |
| Minimum feedback | ≥ 30 eligible samples, with ≥ 10 positive and ≥ 10 negative. Below that the result is `insufficient_feedback` and no candidate is produced. |
| Reviewer contribution cap | No reviewer may hold more than 35% of the total sample weight (iterative down-weighting). |
| Non-alert sampling | A random 3% audit review of days the baseline did not alert on, so missed incidents can be seen. Inverse-probability weights: 1 for alerted days, 1/0.03 for audit days. |
| Search space (bounded) | `ueba.k` ∈ {1.5, 2, 3, 4} × `sources.ueba.weight` ∈ {0.5, 1, 1.5} × `normalization.tail_start.xgboost` ∈ {0.85, 0.9, 0.95}: 36 points, including the baseline (2, 1, 0.9). |
| Frozen | Models, XGBoost threshold, aggregation method, band basis, Isolation Forest weight (0), semantic contribution (disabled), corroboration rules, temporal parameters, normalization tables. |
| Workload | Every configuration is compared at the same alert volume: the number of days risk_v1.0 alerts on in that cohort (159 on tuning, 182 on held-out). This count is label-free. A candidate takes its top N days by its own ranking score. |
| Selection | Feedback only. Pick the configuration with the highest inverse-probability (Horvitz–Thompson) estimate of reviewed-positive days in its top N. Ties go to the configuration with the fewest changes. |
| Acceptance guard | The 5th percentile of a bootstrap (500 resamples of the reviewed sample) of the estimated gain must be above 0, and the point gain must be at least 2%. Otherwise the baseline is retained. |
| Evaluation | Held-out partition only, after selection, against CERT ground truth. |

**Data.** `data/processed/risk_eval/signals.parquet`, the same partitions as Phase 6.
- **Tuning:** 141 users (10 insiders), 9,491 days, 180 suspicious.
- **Held-out:** 145 users (11 insiders), 10,289 days, 218 suspicious.
- The two partitions are user-disjoint, and the in-sample partition is unused.

**Baseline reproduction.** The frozen config gives exactly the Phase 6 numbers:
- tuning tp 88 / fp 71;
- held-out tp 119 / fp 63 (`matches_phase6: true`).

### Simulated review process (tuning partition only)

- **Reviewers:** six simulated reviewers, each review assigned at random.
- **Negative judgements:** a single routine decision.
- **Positive judgements:** a two-person proposal.
  - A second, different reviewer judges independently.
  - If the two agree, the proposal is confirmed. If not, it is disputed and a third reviewer's judgement becomes the resolution.
  - 10% of disputes are left unresolved at the cutoff.
- **Needs more information:** 5% of reviews.
- **Timing:** review delays of 0–10 days. The feedback cutoff is 7 days after the tuning window; later reviews are not yet effective.
- **Pipeline:** every simulated decision becomes an `eligibility.Alert` / `Decision` object and passes through `employee_day_labels` at the cutoff, exactly like operational feedback.

**Noise models.** p ∈ {0, 5, 10, 20}%; each type is a separate experiment.

| Model | Flip probability |
|---|---|
| Symmetric | p for every judgement |
| Asymmetric | p for missed positives, p/4 for false alarms |
| Reviewer-correlated | 3p for 2 of the 6 reviewers, 0 for the others (mean p) |

Seeds: 11, 23, 37, 41, 59.

## 2. Results

### 2.1 Eligible samples and label noise (means over 5 seeds)

| Noise | p | Eligible | Positive | Negative | Label error in eligible sample | Disputed | Unresolved |
|---|---|---|---|---|---|---|---|
| symmetric | 0 | 412.8 | 85.2 | 327.6 | 0.000 | 0 | 0 |
| symmetric | 0.05 | 404.2 | 84.4 | 319.8 | 0.020 | 18.6 | 1.0 |
| symmetric | 0.10 | 408.4 | 83.2 | 325.2 | 0.031 | 36.8 | 5.2 |
| symmetric | 0.20 | 419.0 | 94.2 | 324.8 | 0.113 | 70.4 | 7.0 |
| asymmetric | 0 | 398.8 | 87.8 | 311.0 | 0.000 | 0 | 0 |
| asymmetric | 0.05 | 414.0 | 79.2 | 334.8 | 0.013 | 9.4 | 1.2 |
| asymmetric | 0.10 | 416.4 | 77.4 | 339.0 | 0.025 | 18.4 | 1.2 |
| asymmetric | 0.20 | 406.6 | 64.4 | 342.2 | 0.055 | 29.6 | 1.8 |
| reviewer-corr. | 0 | 421.8 | 84.8 | 337.0 | 0.000 | 0 | 0 |
| reviewer-corr. | 0.05 | 409.4 | 83.2 | 326.2 | 0.008 | 19.2 | 1.4 |
| reviewer-corr. | 0.10 | 415.8 | 82.2 | 333.6 | 0.028 | 38.0 | 2.6 |
| reviewer-corr. | 0.20 | 410.6 | 80.0 | 330.6 | 0.082 | 67.6 | 6.6 |

Every run was `sufficient`, with about 400 eligible samples and 62–101 positives.

**Observation: two-person review reduces label noise.** The error rate in the eligible sample is always below the injected rate. At 20% symmetric noise it is 11.3%, at 20% asymmetric 5.5%. Positive labels need two agreeing reviewers, or a third reviewer's resolution, so many false positives are filtered out. Unresolved disputes are excluded instead of becoming labels.

This is a property of the simulation's independence assumption. Real reviewers who share biases would filter less.

### 2.2 Decisions

All 60 runs ended in `baseline_retained` (0 `candidate_proposed`, 0 `insufficient_feedback`).

### 2.3 What the argmax candidate would have done (held-out, ground truth)

These numbers are diagnostics. They were not used for selection.

| Noise | p | Argmax ≠ baseline | Worse than baseline | Better | Held-out F1 of argmax: mean ± sd (min–max) |
|---|---|---|---|---|---|
| symmetric | 0 | 1/5 | 1 | 0 | 0.521 ± 0.199 (0.165–0.610) |
| symmetric | 0.05 | 3/5 | 1 | 2 | 0.539 ± 0.216 (0.155–0.675) |
| symmetric | 0.10 | 1/5 | 0 | 1 | 0.611 ± 0.002 (0.610–0.615) |
| symmetric | 0.20 | 3/5 | 2 | 1 | 0.508 ± 0.240 (0.080–0.645) |
| asymmetric | 0 | 2/5 | 0 | 2 | 0.612 ± 0.003 (0.610–0.615) |
| asymmetric | 0.05 | 3/5 | 0 | 2 | 0.624 ± 0.029 (0.610–0.675) |
| asymmetric | 0.10 | 2/5 | 0 | 2 | 0.624 ± 0.019 (0.610–0.645) |
| asymmetric | 0.20 | 2/5 | 0 | 1 | 0.615 ± 0.011 (0.610–0.635) |
| reviewer-corr. | 0 | 2/5 | 1 | 1 | 0.532 ± 0.213 (0.155–0.675) |
| reviewer-corr. | 0.05 | 2/5 | 0 | 1 | 0.615 ± 0.011 (0.610–0.635) |
| reviewer-corr. | 0.10 | 1/5 | 0 | 1 | 0.615 ± 0.011 (0.610–0.635) |
| reviewer-corr. | 0.20 | 2/5 | 2 | 0 | 0.430 ± 0.247 (0.155–0.610) |

The baseline column is risk_v1.0 at matched volume: held-out F1 0.610.

**Parameter stability is poor.** Nine different non-baseline grid points were the argmax at least once, and no single point dominated at any noise level. Even at 0% noise the argmax changes with the seed, because the audit sample changes with it.

### 2.4 Held-out comparison

**Baselines.**

| Configuration (held-out, 182 alerts) | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR (normal users) | Alerts / 1,000 normal-user days | Insiders detected (of 11) |
|---|---|---|---|---|---|---|---|---|
| risk_v1.0 as deployed (bands) | 0.654 | 0.546 | 0.595 | 0.640 | 0.923 | 0.0050 | 5.01 | 5 |
| risk_v1.0, volume-matched ranking | 0.670 | 0.560 | 0.610 | 0.640 | 0.923 | 0.0041 | 4.07 | 6 |

**Argmax candidates.**

| Candidate (times selected / times passing the guard) | Precision | Recall | F1 | PR-AUC | ROC-AUC | Alerts / 1,000 normal-user days | Insiders detected |
|---|---|---|---|---|---|---|---|
| ueba w 0.5, tail 0.95 (3 / 0) | 0.742 | 0.619 | 0.675 | 0.702 | 0.873 | 3.86 | 6 |
| k 3, tail 0.95 (4 / 0); also the ground-truth ceiling | 0.709 | 0.592 | 0.645 | 0.678 | 0.942 | 4.70 | 6 |
| k 3 (3 / 0) | 0.698 | 0.583 | 0.635 | 0.669 | 0.943 | 3.34 | 6 |
| tail 0.95 (4 / 0) | 0.676 | 0.564 | 0.615 | 0.627 | 0.918 | 5.53 | 6 |
| tail 0.85 (3 / 0) | 0.670 | 0.560 | 0.610 | 0.643 | 0.930 | 3.34 | 5 |
| k 1.5, tail 0.95 (1 / 0) | 0.654 | 0.546 | 0.595 | 0.581 | 0.904 | 6.05 | 6 |
| k 4, w 1.5, tail 0.95 (2 / 0) | 0.181 | 0.151 | 0.165 | 0.161 | 0.878 | 14.51 | 7 |
| k 4, w 1.5 (3 / 0) | 0.170 | 0.142 | 0.155 | 0.146 | 0.870 | 14.82 | 7 |
| k 1.5, w 1.5 (1 / 0) | 0.088 | 0.073 | 0.080 | 0.051 | 0.728 | 16.60 | 6 |

**Scenarios (held-out insiders: scenario 1 = 2 users, 2 = 5, 3 = 4).**
- Every configuration detected **0 of 4 scenario-3 insiders**. Feedback learning cannot fix this, because those days produce no strong signal in any source.
- Scenario 2: 4 of 5 for all of these configurations.
- Scenario 1: 1–2 of 2.
- Per-scenario counts are in `candidate_evaluation_results.json`.

**Trade-offs.**
- **Higher UEBA weight.** Candidates with w 1.5 and large k flood the queue with ordinary-behaviour deviations (14–17 alerts per 1,000 normal-user days at the same total volume). They detect one more insider user but lose about 75% of suspicious-day precision.
- **"Best" held-out F1.** The highest held-out F1 (w 0.5) comes with a lower ROC-AUC (0.873 against 0.923).

## 3. Why the guard refused, and what that means

- **The estimate is noisy.** Reviewed-positive days at matched volume are estimated from about 85 positive samples. Any positive found by the 3% audit carries a weight of 33.3.
  - The typical apparent gain of about +30 is one audit-sampled positive entering the candidate's top N, minus one alerted positive leaving it.
  - Its bootstrap lower bound is ≤ 0, so the guard refuses.
- **The potential improvement is small.** The ground-truth ceiling at matched volume is 98 against 89 true positive days on tuning (+10%). On held-out it is F1 0.645 against 0.610.
  - Detecting a gain of that size from feedback needs more audit reviews (lower variance) or far more alerts over time.
- **The unguarded argmax is dangerous.** In 7 of 60 runs it would have chosen a configuration with held-out F1 ≤ 0.165. The guard prevented all of them.
  - Feedback learning without a statistical guard and a human release decision would be harmful here.

**Implication for AURA.** The feedback loop is functional: decisions → eligibility → samples → candidates → evaluation → research-only artefacts. On the current data, though, it supports **no** change to risk_v1.0. A future proposal should come from real, accumulated analyst feedback with a larger audit sample. It also needs the separately approved release process (migration 009 freezes configuration publication).

## 4. Candidate artefacts

- **Where:** `candidate_evaluation_results.json` lists the 9 distinct argmax configurations.
- **What each records:** the version (`cand_sim_NN`), parent `risk_v1.0`, its exact changes, and the canonical migration-009 `config_sha256`.
- **How the hash is checked:** the HTTP-over-SQL test shows the Python hash equals the hash the database trigger computes.
- **Each is marked:** `feedback_source: simulated_offline` and `recommendation: research_only`.
- Migration 009 refuses approval of any simulated candidate (tested: 422).
- None was inserted into any database.

## 5. Operational feedback

Live analyst decisions: 0 (009 is not deployed and the live `analyst_feedback` table has 0 rows). Running the same pipeline on operational feedback returns `insufficient_feedback`: 0 eligible, 0 positive, 0 negative. No candidate is produced.

## 6. Limitations

- The simulated reviewers follow a parametric noise model. They do not reproduce real analyst behaviour, expertise differences, fatigue, case difficulty or shared bias. The noise filtering by two-person review is an upper bound under independence.
- Ground truth shares provenance with the XGBoost training data (CERT r4.2). Held-out users are disjoint from tuning users but not an independent dataset.
- There are 10 tuning and 11 held-out insider users. One user changes detection by 9 percentage points, and scenario counts are 2–5 users.
- Comparisons use volume-matched ranking. A candidate's band semantics (corroboration cap, accumulated bands) would need re-fitting in an approved release.
- The search covered 3 parameters × 36 points only.

## 7. Reproduce

```text
venv/Scripts/python.exe scripts/run_feedback_experiments.py           # ~25 s, peak RSS ~0.8 GB
venv/Scripts/python.exe scripts/test_feedback_learning.py             # 9 checks (policy units + artefact checks)
```

- **Outputs:** `reports/feedback_noise_experiment.csv` (one row per run) and `reports/candidate_evaluation_results.json`.
- **Provenance recorded there:** script SHA-256, `signals.parquet` SHA-256, frozen-config hashes, seeds and policy.
