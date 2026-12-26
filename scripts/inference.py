"""
Phase 7: Reusable inference module for the AURA tabular insider-threat
pipeline.

Loads the Random Forest, XGBoost and Isolation Forest models once,
validates structured behavioral feature input, and returns supervised
classification scores and unsupervised anomaly scores *separately*.
They are intentionally not combined into a single risk score here.
"""

import time
from pathlib import Path

import joblib
import numpy as np
import shap
import xgboost as xgb

from common import FEATURE_COLUMNS, MODELS_TABULAR, load_json


class InvalidFeatureInput(ValueError):
    pass


class TabularInferenceEngine:
    """Loads all three tabular models once and serves predictions."""

    # Thresholds chosen during Phase 4 evaluation (validation-tuned,
    # ~1% false-positive-rate operating point). Kept here so callers
    # get a usable default label without re-deriving thresholds.
    SUPERVISED_THRESHOLDS = {
        "random_forest": None,  # filled in from evaluation_results.json if present
        "xgboost": None,
    }

    def __init__(self, models_dir=MODELS_TABULAR):
        self.models_dir = Path(models_dir)

        self.feature_schema = load_json(self.models_dir / "feature_schema.json")
        self.feature_columns = self.feature_schema["feature_columns_in_order"]

        self.model_metadata = load_json(self.models_dir / "model_metadata.json")

        self.random_forest = joblib.load(self.models_dir / "random_forest.joblib")

        self.xgboost_model = xgb.XGBClassifier()
        self.xgboost_model.load_model(str(self.models_dir / "xgboost.json"))

        self.isolation_forest = joblib.load(self.models_dir / "isolation_forest.joblib")

        self._xgb_explainer = shap.TreeExplainer(self.xgboost_model)

        # Default operating thresholds; fall back to 0.5 if evaluation
        # results are not available at inference time.
        self._thresholds = {"random_forest": 0.5, "xgboost": 0.5}
        try:
            reports_dir = self.models_dir.parent.parent / "reports"
            eval_results = load_json(reports_dir / "evaluation_results.json")
            for model_name in ("random_forest", "xgboost"):
                self._thresholds[model_name] = eval_results["models"][model_name][
                    "thresholds"
                ]["fpr_1pct"]["threshold_value"]
        except (FileNotFoundError, KeyError):
            pass

    # Every one of the 15 features is a non-negative integer count or
    # flag; day_of_week and is_weekend additionally have a restricted
    # value range. These rules are validated at input time so a bad
    # upstream feature-extraction result is rejected here rather than
    # silently scored.
    DAY_OF_WEEK_COLUMN = "day_of_week"
    IS_WEEKEND_COLUMN = "is_weekend"

    def validate_features(self, feature_dict):
        missing = [c for c in self.feature_columns if c not in feature_dict]
        if missing:
            raise InvalidFeatureInput(f"Missing required features: {missing}")

        extra = [k for k in feature_dict if k not in self.feature_columns]

        values = []
        invalid = []
        for col in self.feature_columns:
            v = feature_dict[col]

            if isinstance(v, bool) or not isinstance(v, (int, float, np.integer, np.floating)):
                invalid.append((col, v, "non-numeric"))
                continue
            if isinstance(v, float) and (np.isnan(v) or np.isinf(v)):
                invalid.append((col, v, "NaN or infinite"))
                continue
            if v < 0:
                invalid.append((col, v, "negative activity count"))
                continue
            if float(v) != int(v):
                invalid.append((col, v, "fractional count value"))
                continue
            if col == self.DAY_OF_WEEK_COLUMN and int(v) not in range(7):
                invalid.append((col, v, "day_of_week must be 0-6"))
                continue
            if col == self.IS_WEEKEND_COLUMN and int(v) not in (0, 1):
                invalid.append((col, v, "is_weekend must be 0 or 1"))
                continue

            values.append(float(v))

        if invalid:
            raise InvalidFeatureInput(f"Invalid feature values: {invalid}")

        return np.array(values, dtype=np.float64).reshape(1, -1), extra

    def predict(self, feature_dict):
        X, extra_keys = self.validate_features(feature_dict)

        t0 = time.perf_counter()

        rf_score = float(self.random_forest.predict_proba(X)[0, 1])
        xgb_score = float(self.xgboost_model.predict_proba(X)[0, 1])
        anomaly_score = float(-self.isolation_forest.score_samples(X)[0])

        shap_values = self._xgb_explainer.shap_values(X)
        if isinstance(shap_values, list):
            shap_values = shap_values[1]
        if shap_values.ndim == 3:
            shap_values = shap_values[:, :, 1]
        contributions = sorted(
            zip(self.feature_columns, X[0].tolist(), shap_values[0].tolist()),
            key=lambda item: -abs(item[2]),
        )
        top_contributors = [
            {"feature": f, "value": v, "shap_value": round(s, 5)}
            for f, v, s in contributions[:5]
        ]

        latency = time.perf_counter() - t0

        result = {
            "supervised": {
                "random_forest": {
                    "suspicious_probability": round(rf_score, 5),
                    "predicted_label": (
                        "suspicious"
                        if rf_score >= self._thresholds["random_forest"]
                        else "normal"
                    ),
                    "threshold_used": self._thresholds["random_forest"],
                },
                "xgboost": {
                    "suspicious_probability": round(xgb_score, 5),
                    "predicted_label": (
                        "suspicious"
                        if xgb_score >= self._thresholds["xgboost"]
                        else "normal"
                    ),
                    "threshold_used": self._thresholds["xgboost"],
                },
            },
            "anomaly": {
                "isolation_forest": {
                    "anomaly_score": round(anomaly_score, 5),
                    "note": (
                        "Unsupervised score; higher means more anomalous "
                        "relative to normal training records. Not a "
                        "calibrated probability and not combined with "
                        "the supervised scores above."
                    ),
                }
            },
            "explanation": {
                "method": "SHAP (TreeExplainer) on XGBoost, top 5 by |SHAP|",
                "top_contributing_features": top_contributors,
                "disclaimer": (
                    "Feature attributions describe model sensitivity, "
                    "not evidence of intent or wrongdoing."
                ),
            },
            "model_versions": {
                "random_forest": self.model_metadata["models"]["random_forest"]["train_info"].get(
                    "best_params"
                ),
                "xgboost": self.model_metadata["models"]["xgboost"]["train_info"].get(
                    "best_params"
                ),
                "isolation_forest": self.model_metadata["models"]["isolation_forest"][
                    "train_info"
                ].get("best_params"),
            },
            "inference_latency_sec": round(latency, 6),
            "ignored_extra_fields": extra_keys,
        }

        return result


if __name__ == "__main__":
    engine = TabularInferenceEngine()
    sample = {col: 0 for col in engine.feature_columns}
    sample["logon_count"] = 1
    sample["logoff_count"] = 1
    print(engine.predict(sample))
