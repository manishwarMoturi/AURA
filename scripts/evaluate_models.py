"""
Phase 4: Evaluate Random Forest, XGBoost and Isolation Forest on the
validation and test splits, including an always-normal baseline,
validation-only threshold tuning, and per-scenario breakdowns.

Also finalizes Phase 6 artifacts: feature_schema.json and
model_metadata.json.
"""

import sys
import time
import platform

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    confusion_matrix,
    roc_curve,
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


def load_models():
    rf = joblib.load(MODELS_TABULAR / "random_forest.joblib")

    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(str(MODELS_TABULAR / "xgboost.json"))

    iso = joblib.load(MODELS_TABULAR / "isolation_forest.joblib")

    return rf, xgb_model, iso


def get_scores(model_name, model, X):
    t0 = time.perf_counter()
    if model_name == "isolation_forest":
        scores = -model.score_samples(X)
    else:
        scores = model.predict_proba(X)[:, 1]
    elapsed = time.perf_counter() - t0
    per_sample_latency = elapsed / len(X)
    return scores, per_sample_latency


def compute_full_metrics(y_true, scores, threshold):
    y_pred = (scores >= threshold).astype(int)

    metrics = {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }

    if len(set(y_true.tolist())) > 1:
        metrics["roc_auc"] = float(roc_auc_score(y_true, scores))
        metrics["pr_auc"] = float(average_precision_score(y_true, scores))
    else:
        metrics["roc_auc"] = None
        metrics["pr_auc"] = None

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    metrics["confusion_matrix"] = {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
    metrics["false_positive_rate"] = float(fp / (fp + tn)) if (fp + tn) > 0 else None
    metrics["false_negative_rate"] = float(fn / (fn + tp)) if (fn + tp) > 0 else None

    return metrics


def tune_threshold_for_fpr(y_val, val_scores, target_fpr):
    fpr, tpr, thresholds = roc_curve(y_val, val_scores)
    # roc_curve returns fpr sorted ascending; pick the threshold with the
    # largest fpr still <= target, to stay within budget.
    valid = np.where(fpr <= target_fpr)[0]
    if len(valid) == 0:
        return float(thresholds[0])
    idx = valid[np.argmax(fpr[valid])]
    return float(thresholds[idx])


def always_normal_baseline(y_true):
    y_pred = np.zeros_like(y_true)
    scores = np.zeros_like(y_true, dtype=float)
    return compute_full_metrics(y_true, scores, threshold=0.5), y_pred


def main():
    print("=" * 70)
    print("PHASE 4: MODEL EVALUATION")
    print("=" * 70)

    val_df = load_split("validation")
    test_df = load_split("test")

    X_val = val_df[FEATURE_COLUMNS].to_numpy()
    y_val = val_df[LABEL_COLUMN].to_numpy()
    X_test = test_df[FEATURE_COLUMNS].to_numpy()
    y_test = test_df[LABEL_COLUMN].to_numpy()

    rf, xgb_model, iso = load_models()
    models = {
        "random_forest": rf,
        "xgboost": xgb_model,
        "isolation_forest": iso,
    }

    model_sizes = {
        "random_forest": (MODELS_TABULAR / "random_forest.joblib").stat().st_size,
        "xgboost": (MODELS_TABULAR / "xgboost.json").stat().st_size,
        "isolation_forest": (MODELS_TABULAR / "isolation_forest.joblib").stat().st_size,
    }

    results = {"baselines": {}, "models": {}}

    print("\nAlways-normal baseline:")
    for split_name, y in [("validation", y_val), ("test", y_test)]:
        baseline_metrics, _ = always_normal_baseline(y)
        results["baselines"][split_name] = baseline_metrics
        print(
            f"  {split_name}: accuracy={baseline_metrics['accuracy']:.5f} "
            f"(misleadingly high; recall={baseline_metrics['recall']}, "
            f"precision={baseline_metrics['precision']})"
        )

    comparison_rows = []

    for model_name, model in models.items():
        print(f"\n--- {model_name} ---")

        val_scores, val_latency = get_scores(model_name, model, X_val)
        test_scores, test_latency = get_scores(model_name, model, X_test)

        # Threshold tuning on validation only.
        default_threshold = 0.5
        thresholds_to_report = {
            "default_0.5": default_threshold,
            "fpr_1pct": tune_threshold_for_fpr(y_val, val_scores, 0.01),
            "fpr_5pct": tune_threshold_for_fpr(y_val, val_scores, 0.05),
        }

        model_result = {
            "model_size_bytes": model_sizes[model_name],
            "val_inference_latency_sec_per_sample": val_latency,
            "test_inference_latency_sec_per_sample": test_latency,
            "thresholds": {},
        }

        for label, thresh in thresholds_to_report.items():
            val_metrics = compute_full_metrics(y_val, val_scores, thresh)
            test_metrics = compute_full_metrics(y_test, test_scores, thresh)
            model_result["thresholds"][label] = {
                "threshold_value": thresh,
                "validation": val_metrics,
                "test": test_metrics,
            }

            print(
                f"  [{label}] thresh={thresh:.4f} | test: "
                f"precision={test_metrics['precision']:.4f} "
                f"recall={test_metrics['recall']:.4f} "
                f"f1={test_metrics['f1']:.4f} "
                f"FPR={test_metrics['false_positive_rate']:.5f} "
                f"bal_acc={test_metrics['balanced_accuracy']:.4f}"
            )

            comparison_rows.append(
                {
                    "model": model_name,
                    "threshold_policy": label,
                    "threshold_value": thresh,
                    "split": "test",
                    **{k: v for k, v in test_metrics.items() if k != "confusion_matrix"},
                    "tn": test_metrics["confusion_matrix"]["tn"],
                    "fp": test_metrics["confusion_matrix"]["fp"],
                    "fn": test_metrics["confusion_matrix"]["fn"],
                    "tp": test_metrics["confusion_matrix"]["tp"],
                }
            )

        # Rank-based metrics independent of threshold (overall separability).
        model_result["test_roc_auc"] = (
            float(roc_auc_score(y_test, test_scores))
            if len(set(y_test.tolist())) > 1
            else None
        )
        model_result["test_pr_auc"] = (
            float(average_precision_score(y_test, test_scores))
            if len(set(y_test.tolist())) > 1
            else None
        )

        print(
            f"  Overall test ROC-AUC={model_result['test_roc_auc']:.4f}, "
            f"PR-AUC={model_result['test_pr_auc']:.4f}"
        )

        # Per-scenario breakdown on test set, using the fpr_1pct threshold.
        chosen_thresh = thresholds_to_report["fpr_1pct"]
        test_pred = (test_scores >= chosen_thresh).astype(int)
        scenario_breakdown = {}
        for scenario_id in sorted(test_df["scenario"].unique()):
            mask = (test_df["scenario"] == scenario_id).to_numpy()
            y_s = y_test[mask]
            if len(y_s) == 0:
                continue
            pred_s = test_pred[mask]
            scenario_breakdown[str(scenario_id)] = {
                "n_records": int(mask.sum()),
                "n_suspicious": int((y_s == 1).sum()),
                "recall_if_any_suspicious": (
                    float(recall_score(y_s, pred_s, zero_division=0))
                    if (y_s == 1).sum() > 0
                    else None
                ),
                "n_flagged": int(pred_s.sum()),
            }
        model_result["per_scenario_test_breakdown_at_fpr_1pct"] = scenario_breakdown

        results["models"][model_name] = model_result

    save_json(results, REPORTS_DIR / "evaluation_results.json")
    pd.DataFrame(comparison_rows).to_csv(REPORTS_DIR / "model_comparison.csv", index=False)

    print("\nSaved reports/evaluation_results.json")
    print("Saved reports/model_comparison.csv")

    # ------------------------------------------------------------
    # Phase 6 finalization: feature_schema.json, model_metadata.json
    # ------------------------------------------------------------
    rf_info = load_json(MODELS_TABULAR / "random_forest_train_info.json")
    xgb_info = load_json(MODELS_TABULAR / "xgboost_train_info.json")
    iso_info = load_json(MODELS_TABULAR / "isolation_forest_train_info.json")

    save_json(
        {
            "feature_columns_in_order": FEATURE_COLUMNS,
            "label_column": LABEL_COLUMN,
            "label_meaning": {"0": "normal", "1": "suspicious"},
            "excluded_columns": ["user", "date", "scenario"],
            "excluded_columns_reason": (
                "Metadata / identifiers retained separately for "
                "traceability and scenario breakdown, excluded from "
                "model input to prevent leakage and overfitting to "
                "user identity."
            ),
            "dataset": "mdhuzaifa12/CERT-SLM-Dataset-v1",
        },
        MODELS_TABULAR / "feature_schema.json",
    )

    save_json(
        {
            "created": pd.Timestamp.utcnow().isoformat(),
            "random_seed": RANDOM_SEED,
            "python_version": platform.python_version(),
            "sklearn_version": sklearn.__version__,
            "xgboost_version": xgb.__version__,
            "dataset": "mdhuzaifa12/CERT-SLM-Dataset-v1",
            "feature_columns_in_order": FEATURE_COLUMNS,
            "models": {
                "random_forest": {
                    "file": "random_forest.joblib",
                    "train_info": rf_info,
                },
                "xgboost": {
                    "file": "xgboost.json",
                    "train_info": xgb_info,
                },
                "isolation_forest": {
                    "file": "isolation_forest.joblib",
                    "train_info": iso_info,
                },
            },
        },
        MODELS_TABULAR / "model_metadata.json",
    )

    print("Saved models/tabular/feature_schema.json")
    print("Saved models/tabular/model_metadata.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
