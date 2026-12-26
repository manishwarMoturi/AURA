"""
Task 7: End-to-end pipeline — raw-ish CERT activity -> normalized
events -> daily feature aggregation -> existing TabularInferenceEngine
(scripts/inference.py, unchanged).

Runs only against the data actually available (the 70 known r4.2
insiders' observable events + their aggregated daily features from
Tasks 3/4). Given the confirmed feature-distribution mismatch in
reports/daily_feature_extraction_comparison.json, XGBoost scores
produced here should be read as a pipeline-mechanics test, not a
validated detection result. This is stated in every output record,
not just this docstring.
"""

import sys
import time

import pandas as pd

from common import DATA_PROCESSED, FEATURE_COLUMNS, REPORTS_DIR, save_json
from inference import TabularInferenceEngine, InvalidFeatureInput

sys.stdout.reconfigure(encoding="utf-8")

COMPATIBILITY_WARNING = (
    "Features for this user-day were extracted from a sparse, "
    "flagged-event-only excerpt of this user's activity (not a "
    "complete daily log — see reports/daily_feature_extraction_"
    "comparison.json). Confirmed to be drastically out of distribution "
    "versus the model's training data for most count features. This "
    "score is a pipeline-mechanics result, not a validated detection."
)


def main():
    print("=" * 70)
    print("TASK 7: END-TO-END DETECTION PIPELINE")
    print("=" * 70)

    print("\nLoading inference engine (models loaded once)...")
    engine = TabularInferenceEngine()
    print("Engine ready.")

    daily_features = pd.read_parquet(
        DATA_PROCESSED / "daily_features" / "r4_2_insider_daily_features.parquet"
    )
    event_refs = pd.read_parquet(DATA_PROCESSED / "evidence" / "event_to_incident_references.parquet")
    ground_truth = pd.read_parquet(DATA_PROCESSED / "evidence" / "ground_truth_mapping.parquet")

    print(f"\nRunning pipeline over {len(daily_features)} extracted user-days...")

    results = []
    errors = []
    t_start = time.perf_counter()

    for _, row in daily_features.iterrows():
        feat = {c: row[c] for c in FEATURE_COLUMNS}
        user = row["user"]
        date = row["date"]

        try:
            prediction = engine.predict(feat)
        except InvalidFeatureInput as e:
            errors.append({"user": user, "date": date, "error": str(e)})
            continue

        supporting_events = event_refs[event_refs["user"] == user][
            ["event_id", "event_type", "timestamp", "source_file"]
        ].head(10).to_dict(orient="records")

        gt_row = ground_truth[ground_truth["user"] == user]
        gt_scenario = (
            int(gt_row["insiders_csv_scenario"].iloc[0]) if len(gt_row) else None
        )

        results.append(
            {
                "user_id": user,
                "activity_date": date,
                "extracted_features": feat,
                "xgboost": prediction["supervised"]["xgboost"],
                "random_forest": prediction["supervised"]["random_forest"],
                "experimental_anomaly_score": prediction["anomaly"]["isolation_forest"],
                "shap_explanation": prediction["explanation"],
                "supporting_event_references": supporting_events,
                "model_versions": prediction["model_versions"],
                "inference_latency_sec": prediction["inference_latency_sec"],
                "ground_truth_scenario_for_this_user": gt_scenario,
                "compatibility_warning": COMPATIBILITY_WARNING,
            }
        )

    total_time = time.perf_counter() - t_start

    print(f"Processed {len(results)} user-days successfully, {len(errors)} errors.")
    print(f"Total pipeline time: {total_time:.2f}s ({total_time / max(1, len(results)):.4f}s/user-day)")

    n_xgb_suspicious = sum(1 for r in results if r["xgboost"]["predicted_label"] == "suspicious")
    print(f"XGBoost flagged {n_xgb_suspicious}/{len(results)} user-days as suspicious (at its validation-tuned ~1% FPR threshold).")
    print(
        "REMINDER: these user-days are drawn entirely from known-incident "
        "windows; a high flag rate here is expected and does not by "
        "itself validate the model given the feature-distribution "
        "mismatch already documented."
    )

    save_json(
        {
            "n_user_days_processed": len(results),
            "n_errors": len(errors),
            "errors": errors,
            "total_pipeline_time_sec": total_time,
            "n_xgboost_flagged_suspicious": n_xgb_suspicious,
            "compatibility_warning": COMPATIBILITY_WARNING,
            "results": results,
        },
        REPORTS_DIR / "detection_pipeline_results.json",
    )
    print("\nSaved reports/detection_pipeline_results.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
