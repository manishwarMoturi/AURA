"""
Phase 5: Explainability.

SHAP (TreeExplainer) for Random Forest and XGBoost on a bounded sample
of test records, plus feature importances already captured at training
time. Selected example explanations for one normal, one true-positive,
one false-positive and one false-negative test record per supervised
model. Isolation Forest is not a standard SHAP TreeExplainer target;
a simpler mean-feature-deviation-from-normal-baseline explanation is
used for it instead, noted as such.

Feature importance / SHAP values indicate which inputs moved the
model's score. They are not evidence of malicious intent and must not
be interpreted that way.
"""

import sys

import joblib
import numpy as np
import pandas as pd
import shap
import xgboost as xgb

from common import (
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    MODELS_TABULAR,
    REPORTS_DIR,
    RANDOM_SEED,
    load_split,
    save_json,
)

sys.stdout.reconfigure(encoding="utf-8")

SHAP_SAMPLE_SIZE = 300


def load_models():
    rf = joblib.load(MODELS_TABULAR / "random_forest.joblib")
    xgb_model = xgb.XGBClassifier()
    xgb_model.load_model(str(MODELS_TABULAR / "xgboost.json"))
    iso = joblib.load(MODELS_TABULAR / "isolation_forest.joblib")
    return rf, xgb_model, iso


def shap_summary(model, X_sample, feature_names):
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_sample)

    # Binary classifiers: shap_values may be (n, features) for the
    # positive class already, or a list [class0, class1].
    if isinstance(shap_values, list):
        shap_values = shap_values[1]
    if shap_values.ndim == 3:
        shap_values = shap_values[:, :, 1]

    mean_abs_shap = np.abs(shap_values).mean(axis=0)
    ranking = sorted(
        zip(feature_names, mean_abs_shap.tolist()), key=lambda x: -x[1]
    )
    return shap_values, {k: float(v) for k, v in ranking}


def explain_example(shap_values, idx, feature_names, X_row, extra):
    contributions = sorted(
        zip(feature_names, X_row.tolist(), shap_values[idx].tolist()),
        key=lambda x: -abs(x[2]),
    )
    return {
        **extra,
        "feature_contributions_ranked": [
            {"feature": f, "value": v, "shap_value": round(s, 5)}
            for f, v, s in contributions
        ],
    }


def main():
    print("=" * 70)
    print("PHASE 5: EXPLAINABILITY")
    print("=" * 70)

    rng = np.random.default_rng(RANDOM_SEED)

    test_df = load_split("test")
    X_test = test_df[FEATURE_COLUMNS].to_numpy()
    y_test = test_df[LABEL_COLUMN].to_numpy()

    rf, xgb_model, iso = load_models()

    sample_idx = rng.choice(len(X_test), size=min(SHAP_SAMPLE_SIZE, len(X_test)), replace=False)
    X_sample = X_test[sample_idx]
    y_sample = y_test[sample_idx]

    explainability = {}

    for model_name, model in [("random_forest", rf), ("xgboost", xgb_model)]:
        print(f"\nComputing SHAP values for {model_name} on {len(X_sample)} test rows...")
        shap_values, importance_ranking = shap_summary(model, X_sample, FEATURE_COLUMNS)

        print("  Top 5 features by mean |SHAP|:")
        for feat, val in list(importance_ranking.items())[:5]:
            print(f"    {feat}: {val:.5f}")

        scores = model.predict_proba(X_sample)[:, 1]
        preds = (scores >= 0.5).astype(int)

        tp_idx = np.where((preds == 1) & (y_sample == 1))[0]
        fp_idx = np.where((preds == 1) & (y_sample == 0))[0]
        fn_idx = np.where((preds == 0) & (y_sample == 1))[0]
        normal_idx = np.where((preds == 0) & (y_sample == 0))[0]

        selected_examples = {}
        for label, idx_pool in [
            ("true_positive", tp_idx),
            ("false_positive", fp_idx),
            ("false_negative", fn_idx),
            ("true_negative_normal", normal_idx),
        ]:
            if len(idx_pool) == 0:
                selected_examples[label] = {"note": "none found in sample"}
                continue
            i = idx_pool[0]
            selected_examples[label] = explain_example(
                shap_values,
                i,
                FEATURE_COLUMNS,
                X_sample[i],
                extra={
                    "true_label": int(y_sample[i]),
                    "predicted_score": float(scores[i]),
                    "predicted_label": int(preds[i]),
                },
            )

        explainability[model_name] = {
            "mean_abs_shap_importance": importance_ranking,
            "selected_examples": selected_examples,
            "shap_sample_size": int(len(X_sample)),
        }

    # Isolation Forest: no standard SHAP TreeExplainer path used here.
    # Use deviation-from-normal-mean as a simple, clearly-labeled
    # substitute explanation, not SHAP.
    print("\nIsolation Forest: computing deviation-from-normal-mean explanation (not SHAP)...")
    train_df = load_split("train")
    normal_means = train_df.loc[train_df[LABEL_COLUMN] == 0, FEATURE_COLUMNS].mean().to_numpy()
    normal_stds = train_df.loc[train_df[LABEL_COLUMN] == 0, FEATURE_COLUMNS].std().to_numpy().copy()
    normal_stds[normal_stds == 0] = 1.0

    iso_scores = -iso.score_samples(X_sample)
    iso_preds = (iso_scores >= np.median(iso_scores)).astype(int)  # relative, illustrative only

    tp_idx = np.where((y_sample == 1))[0]
    example_idx = tp_idx[0] if len(tp_idx) else 0
    z_scores = (X_sample[example_idx] - normal_means) / normal_stds

    iso_explainability = {
        "method": "z-score deviation from normal-record feature mean (not SHAP)",
        "example": {
            "true_label": int(y_sample[example_idx]),
            "anomaly_score": float(iso_scores[example_idx]),
            "feature_deviation_ranked": sorted(
                [
                    {
                        "feature": f,
                        "value": float(X_sample[example_idx][i]),
                        "normal_mean": float(normal_means[i]),
                        "z_score": float(z_scores[i]),
                    }
                    for i, f in enumerate(FEATURE_COLUMNS)
                ],
                key=lambda d: -abs(d["z_score"]),
            ),
        },
    }
    explainability["isolation_forest"] = iso_explainability

    explainability["disclaimer"] = (
        "Feature importance and SHAP values describe which inputs most "
        "influenced a model's score. They are statistical attributions, "
        "not evidence of intent, wrongdoing, or verified malicious "
        "activity, and must not be used as the sole basis for any "
        "employment or disciplinary action."
    )

    save_json(explainability, REPORTS_DIR / "explainability.json")
    print("\nSaved reports/explainability.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
