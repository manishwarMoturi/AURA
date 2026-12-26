"""
Task 1 verification / gap-filling for the AURA tabular pipeline.

Does NOT retrain or change the deployed Random Forest / XGBoost /
Isolation Forest models, and does NOT change their operating
thresholds. All analysis here is additive, using the already-trained
models and already-prepared data splits.

Checks:
1. Whether the original hyperparameter-search CV was user-grouped
   (it was not) and a diagnostic re-estimate using the *same* chosen
   hyperparameters under StratifiedGroupKFold, to see whether the
   original CV score was optimistic.
2. Additional validation-tuned threshold policies: 0.1% FPR, 0.5% FPR,
   and max-validation-F1 (previously only default/1%/5% FPR existed).
3. An unseen-feature-vector robustness check: synthetic feature
   vectors outside the observed training range, and interpolated
   combinations absent from the training set, checked for crashes,
   score range validity, and gross behavior.
4. Isolation Forest's complementary detection performance specifically
   on the test records XGBoost misses (false negatives) at its
   deployed ~1%-FPR threshold.
"""

import sys
import time

import joblib
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score
from sklearn.metrics import (
    f1_score,
    roc_curve,
    precision_score,
    recall_score,
)

from common import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    MODELS_TABULAR,
    REPORTS_DIR,
    RANDOM_SEED,
    load_split,
    load_json,
    save_json,
)

sys.stdout.reconfigure(encoding="utf-8")


def check_grouped_cv(train_df):
    print("\n[1] Checking whether hyperparameter-search CV was user-grouped...")

    X = train_df[FEATURE_COLUMNS].to_numpy()
    y = train_df[LABEL_COLUMN].to_numpy()
    groups = train_df["user"].to_numpy()

    rf_info = load_json(MODELS_TABULAR / "random_forest_train_info.json")
    xgb_info = load_json(MODELS_TABULAR / "xgboost_train_info.json")

    from sklearn.ensemble import RandomForestClassifier

    rf = RandomForestClassifier(
        class_weight="balanced_subsample",
        random_state=RANDOM_SEED,
        n_jobs=4,
        min_samples_leaf=2,
        **rf_info["best_params"],
    )
    xgb_model = xgb.XGBClassifier(
        tree_method="hist",
        n_jobs=4,
        random_state=RANDOM_SEED,
        scale_pos_weight=xgb_info["scale_pos_weight"],
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="aucpr",
        **xgb_info["best_params"],
    )

    sgkf = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=RANDOM_SEED)

    results = {}
    for name, model, original_cv_ap in [
        ("random_forest", rf, rf_info["cv_best_average_precision"]),
        ("xgboost", xgb_model, xgb_info["cv_best_average_precision"]),
    ]:
        t0 = time.time()
        scores = cross_val_score(
            model, X, y, groups=groups, cv=sgkf, scoring="average_precision", n_jobs=1
        )
        elapsed = time.time() - t0
        grouped_ap = float(np.mean(scores))
        results[name] = {
            "original_cv_method": "StratifiedKFold (NOT user-grouped)",
            "original_cv_average_precision": original_cv_ap,
            "diagnostic_grouped_cv_method": "StratifiedGroupKFold (user-grouped), same hyperparameters, re-estimated for verification only",
            "diagnostic_grouped_cv_average_precision": grouped_ap,
            "diagnostic_grouped_cv_fold_scores": scores.tolist(),
            "optimism_gap": float(original_cv_ap - grouped_ap),
            "diagnostic_time_sec": elapsed,
        }
        print(
            f"  {name}: original (row-level) CV AP={original_cv_ap:.4f}, "
            f"user-grouped CV AP={grouped_ap:.4f}, "
            f"gap={original_cv_ap - grouped_ap:+.4f} (time {elapsed:.1f}s)"
        )

    results["conclusion"] = (
        "The original hyperparameter-search CV (train_random_forest.py, "
        "train_xgboost.py) used plain StratifiedKFold, which does not "
        "group by user. Since the training split contains many rows per "
        "user, this CV protocol could let a user's other-day rows leak "
        "into the validation fold within a CV iteration, inflating the "
        "CV score used only for hyperparameter selection. The final "
        "train/validation/test split used for all reported results is "
        "separately confirmed user-disjoint (0 overlap) and is "
        "unaffected by this — only the internal 3-fold CV estimate used "
        "to pick hyperparameters is implicated. The diagnostic re-run "
        "above re-estimates CV score under grouping, using the same "
        "already-chosen hyperparameters; it does not change which "
        "hyperparameters were selected or retrain the deployed models."
    )
    return results


def additional_thresholds(val_scores, val_y, test_scores, test_y):
    fpr, tpr, roc_thresholds = roc_curve(val_y, val_scores)

    def threshold_for_fpr(target):
        valid = np.where(fpr <= target)[0]
        if len(valid) == 0:
            return float(roc_thresholds[0])
        idx = valid[np.argmax(fpr[valid])]
        return float(roc_thresholds[idx])

    # Max validation F1 via a scan over score quantiles.
    candidate_thresholds = np.unique(val_scores)
    if len(candidate_thresholds) > 2000:
        candidate_thresholds = np.quantile(candidate_thresholds, np.linspace(0, 1, 2000))

    best_f1, best_thresh = -1, 0.5
    for t in candidate_thresholds:
        pred = (val_scores >= t).astype(int)
        f1 = f1_score(val_y, pred, zero_division=0)
        if f1 > best_f1:
            best_f1, best_thresh = f1, float(t)

    policies = {
        "fpr_0.1pct": threshold_for_fpr(0.001),
        "fpr_0.5pct": threshold_for_fpr(0.005),
        "max_val_f1": best_thresh,
    }

    out = {}
    for name, thresh in policies.items():
        test_pred = (test_scores >= thresh).astype(int)
        val_pred = (val_scores >= thresh).astype(int)
        out[name] = {
            "threshold_value": thresh,
            "validation_f1": float(f1_score(val_y, val_pred, zero_division=0)),
            "test_precision": float(precision_score(test_y, test_pred, zero_division=0)),
            "test_recall": float(recall_score(test_y, test_pred, zero_division=0)),
            "test_f1": float(f1_score(test_y, test_pred, zero_division=0)),
        }
    return out


def unseen_feature_vector_robustness(models, X_train):
    print("\n[3] Unseen-feature-vector robustness check...")

    rng = np.random.default_rng(RANDOM_SEED)
    train_max = X_train.max(axis=0)
    train_min = X_train.min(axis=0)

    cases = {}

    # Case A: far-out-of-range extreme values (5x the observed max per feature).
    extreme_high = (train_max * 5 + 10).reshape(1, -1)
    cases["extreme_high_all_features"] = extreme_high

    # Case B: all zeros (already common for normal rows, included as a
    # sanity floor, not itself "unseen").
    cases["all_zero"] = np.zeros((1, len(FEATURE_COLUMNS)))

    # Case C: interpolated combination absent from the training set —
    # random values within observed per-feature ranges, verified novel.
    existing_rows = set(map(tuple, X_train.astype(np.int64)))
    novel_found = None
    for _ in range(200):
        candidate = rng.integers(
            low=train_min.astype(np.int64),
            high=np.maximum(train_max.astype(np.int64), train_min.astype(np.int64) + 1) + 1,
        )
        if tuple(candidate) not in existing_rows:
            novel_found = candidate.reshape(1, -1).astype(np.float64)
            break
    cases["novel_in_range_combination"] = (
        novel_found if novel_found is not None else extreme_high
    )

    # Case D: negative values (should never occur from real data, but
    # input validation lives in inference.py, not here — this checks
    # raw model robustness, not the validator).
    cases["negative_values"] = -np.abs(extreme_high)

    results = {}
    for case_name, X_case in cases.items():
        case_result = {"input": X_case.tolist()[0]}
        for model_name, model in models.items():
            try:
                if model_name == "isolation_forest":
                    score = float(-model.score_samples(X_case)[0])
                else:
                    score = float(model.predict_proba(X_case)[0, 1])
                finite = np.isfinite(score)
                in_range = (0.0 <= score <= 1.0) if model_name != "isolation_forest" else True
                case_result[model_name] = {
                    "score": score,
                    "finite": bool(finite),
                    "in_expected_range": bool(in_range),
                    "crashed": False,
                }
            except Exception as e:
                case_result[model_name] = {"crashed": True, "error": str(e)}
        results[case_name] = case_result
        print(f"  {case_name}: " + ", ".join(
            f"{m}={results[case_name][m].get('score', 'CRASH')}" for m in models
        ))

    return results


def isolation_forest_complementary_analysis(
    xgb_model, iso_model, test_df, xgb_threshold, iso_threshold
):
    print("\n[4] Isolation Forest complementary detection on XGBoost false negatives...")

    X_test = test_df[FEATURE_COLUMNS].to_numpy()
    y_test = test_df[LABEL_COLUMN].to_numpy()

    xgb_scores = xgb_model.predict_proba(X_test)[:, 1]
    iso_scores = -iso_model.score_samples(X_test)

    xgb_pred = (xgb_scores >= xgb_threshold).astype(int)
    iso_pred = (iso_scores >= iso_threshold).astype(int)

    fn_mask = (y_test == 1) & (xgb_pred == 0)
    n_fn = int(fn_mask.sum())
    n_fn_caught_by_iso = int((iso_pred[fn_mask] == 1).sum())

    union_pred = ((xgb_pred == 1) | (iso_pred == 1)).astype(int)
    union_recall = float(recall_score(y_test, union_pred, zero_division=0))
    union_fp = int(((union_pred == 1) & (y_test == 0)).sum())
    union_fpr = union_fp / max(1, int((y_test == 0).sum()))

    xgb_recall = float(recall_score(y_test, xgb_pred, zero_division=0))
    xgb_fp = int(((xgb_pred == 1) & (y_test == 0)).sum())
    xgb_fpr = xgb_fp / max(1, int((y_test == 0).sum()))

    result = {
        "xgboost_threshold": float(xgb_threshold),
        "isolation_forest_threshold": float(iso_threshold),
        "xgboost_alone": {"recall": xgb_recall, "fpr": xgb_fpr},
        "xgboost_false_negatives_on_test": n_fn,
        "of_those_false_negatives_isolation_forest_also_flags": n_fn_caught_by_iso,
        "isolation_forest_complementary_catch_rate": (
            n_fn_caught_by_iso / n_fn if n_fn > 0 else None
        ),
        "logical_or_union_recall": union_recall,
        "logical_or_union_fpr": union_fpr,
        "union_recall_gain_over_xgboost_alone": union_recall - xgb_recall,
        "union_fpr_cost_over_xgboost_alone": union_fpr - xgb_fpr,
        "note": (
            "This is a diagnostic analysis of whether Isolation Forest "
            "catches anything XGBoost misses; it does not change the "
            "deployed models, thresholds, or create a combined score. "
            "Per prior findings, Isolation Forest's own PR-AUC is weak "
            "(0.007), so any recall gain here should be weighed against "
            "the FPR cost shown."
        ),
    }

    print(
        f"  XGBoost false negatives: {n_fn}; Isolation Forest also flags "
        f"{n_fn_caught_by_iso} of them "
        f"({result['isolation_forest_complementary_catch_rate']})"
    )
    print(
        f"  Logical-OR union: recall {union_recall:.4f} (vs XGBoost alone "
        f"{xgb_recall:.4f}), FPR {union_fpr:.5f} (vs XGBoost alone {xgb_fpr:.5f})"
    )

    return result


def main():
    print("=" * 70)
    print("TASK 1: EVALUATION DELIVERABLE VERIFICATION")
    print("=" * 70)

    train_df = load_split("train")
    val_df = load_split("validation")
    test_df = load_split("test")

    X_train = train_df[FEATURE_COLUMNS].to_numpy()
    X_val = val_df[FEATURE_COLUMNS].to_numpy()
    y_val = val_df[LABEL_COLUMN].to_numpy()
    X_test = test_df[FEATURE_COLUMNS].to_numpy()
    y_test = test_df[LABEL_COLUMN].to_numpy()

    rf = joblib.load(MODELS_TABULAR / "random_forest.joblib")
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(str(MODELS_TABULAR / "xgboost.json"))
    iso = joblib.load(MODELS_TABULAR / "isolation_forest.joblib")

    output = {}

    # 1. Grouped-CV diagnostic.
    output["grouped_cv_diagnostic"] = check_grouped_cv(train_df)

    # 2. Additional threshold policies.
    print("\n[2] Computing additional threshold policies (0.1%, 0.5% FPR, max val F1)...")
    output["additional_thresholds"] = {}
    for model_name, model in [("random_forest", rf), ("xgboost", xgb_model)]:
        val_scores = model.predict_proba(X_val)[:, 1]
        test_scores = model.predict_proba(X_test)[:, 1]
        thresholds = additional_thresholds(val_scores, y_val, test_scores, y_test)
        output["additional_thresholds"][model_name] = thresholds
        for policy, m in thresholds.items():
            print(
                f"  {model_name} [{policy}] thresh={m['threshold_value']:.4f} "
                f"val_f1={m['validation_f1']:.4f} test_precision={m['test_precision']:.4f} "
                f"test_recall={m['test_recall']:.4f} test_f1={m['test_f1']:.4f}"
            )

    # 3. Unseen-feature-vector robustness.
    output["unseen_feature_vector_robustness"] = unseen_feature_vector_robustness(
        {"random_forest": rf, "xgboost": xgb_model, "isolation_forest": iso}, X_train
    )

    # 4. Isolation Forest complementary analysis.
    eval_results = load_json(REPORTS_DIR / "evaluation_results.json")
    xgb_threshold = eval_results["models"]["xgboost"]["thresholds"]["fpr_1pct"]["threshold_value"]
    iso_threshold = eval_results["models"]["isolation_forest"]["thresholds"]["fpr_1pct"]["threshold_value"]
    output["isolation_forest_complementary_analysis"] = isolation_forest_complementary_analysis(
        xgb_model, iso, test_df, xgb_threshold, iso_threshold
    )

    save_json(output, REPORTS_DIR / "evaluation_verification.json")
    print("\nSaved reports/evaluation_verification.json")
    print("\nNo thresholds were changed; no models were retrained.")
    print("\nDone.")


if __name__ == "__main__":
    main()
