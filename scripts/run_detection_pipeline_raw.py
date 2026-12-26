"""
Task 6 (this phase): End-to-end detection pipeline test using the
*real, corrected* features extracted from the complete raw CERT r4.2
logs (scripts/validate_raw_feature_extraction.py's output), run
through the unmodified scripts/inference.py, with email/file evidence
attached where available (scripts/validate_evidence_extraction_raw.py's
output) and source event references.

Raw CERT r4.2 and mdhuzaifa12/CERT-SLM-Dataset-v1 are shared-provenance
data, not independent datasets — confirmed in Tasks 1/2/6 of the prior
phase (all 70 r4.2 insiders.csv users already exist inside the HF
training data) and reconfirmed in this phase (the sampled HF rows ARE
the same user-days as the raw logs, by construction of the sample).
Nothing here is an independent external validation.
"""

import sys
import time
import tracemalloc

import pandas as pd
import psutil

from common import DATA_PROCESSED, FEATURE_COLUMNS, REPORTS_DIR, save_json
from inference import TabularInferenceEngine, InvalidFeatureInput

sys.stdout.reconfigure(encoding="utf-8")


def main():
    print("=" * 70)
    print("TASK 6: END-TO-END PIPELINE TEST ON REAL RAW CERT r4.2 FEATURES")
    print("=" * 70)
    print(
        "\nREMINDER: raw CERT r4.2 and the HF training data are "
        "shared-provenance (the sampled rows below are drawn from HF "
        "rows that are literally the same user-days as these raw logs) "
        "— this is not independent external validation.\n"
    )

    process = psutil.Process()
    mem_before = process.memory_info().rss / 1e6
    tracemalloc.start()

    t0 = time.perf_counter()
    engine = TabularInferenceEngine()
    load_time = time.perf_counter() - t0

    detail = pd.read_csv(REPORTS_DIR / "raw_feature_validation_detail.csv")

    try:
        email_evidence = pd.read_parquet(DATA_PROCESSED / "evidence" / "email_evidence_raw_validated.parquet")
    except FileNotFoundError:
        email_evidence = pd.DataFrame()
    try:
        file_evidence = pd.read_parquet(DATA_PROCESSED / "evidence" / "file_evidence_raw_validated.parquet")
    except FileNotFoundError:
        file_evidence = pd.DataFrame()

    results = []
    errors = []
    t_predict_start = time.perf_counter()

    for _, row in detail.iterrows():
        feat = {c: int(row[f"extracted_{c}"]) for c in FEATURE_COLUMNS}

        try:
            prediction = engine.predict(feat)
        except InvalidFeatureInput as e:
            errors.append({"user": row["user"], "date": row["date"], "error": str(e)})
            continue

        email_match = email_evidence[
            (email_evidence.get("user") == row["user"]) & (email_evidence.get("date") == row["date"])
        ] if len(email_evidence) else pd.DataFrame()
        file_match = file_evidence[
            (file_evidence.get("user") == row["user"]) & (file_evidence.get("date") == row["date"])
        ] if len(file_evidence) else pd.DataFrame()

        results.append(
            {
                "user_id": row["user"],
                "activity_date": row["date"],
                "true_label": "suspicious" if row["label"] == 1 else "normal",
                "extracted_features": feat,
                "hf_features_for_comparison": {c: int(row[f"hf_{c}"]) for c in FEATURE_COLUMNS},
                "xgboost": prediction["supervised"]["xgboost"],
                "random_forest": prediction["supervised"]["random_forest"],
                "experimental_anomaly_score": prediction["anomaly"]["isolation_forest"],
                "shap_top_features": prediction["explanation"]["top_contributing_features"],
                "email_evidence": email_match.to_dict(orient="records")[0] if len(email_match) else None,
                "file_evidence": file_match.to_dict(orient="records")[0] if len(file_match) else None,
                "model_versions": prediction["model_versions"],
                "inference_latency_sec": prediction["inference_latency_sec"],
            }
        )

    predict_time = time.perf_counter() - t_predict_start
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    mem_after = process.memory_info().rss / 1e6

    print(f"Processed {len(results)} real raw-extracted user-days, {len(errors)} input-validation errors.")

    normal_results = [r for r in results if r["true_label"] == "normal"]
    susp_results = [r for r in results if r["true_label"] == "suspicious"]

    xgb_flag_rate_normal = (
        sum(1 for r in normal_results if r["xgboost"]["predicted_label"] == "suspicious") / len(normal_results)
        if normal_results else None
    )
    xgb_flag_rate_suspicious = (
        sum(1 for r in susp_results if r["xgboost"]["predicted_label"] == "suspicious") / len(susp_results)
        if susp_results else None
    )

    print(f"\nOn REAL raw-extracted features (using the corrected 7:00-20:00 boundary):")
    print(f"  XGBoost flag rate on {len(normal_results)} true-normal user-days: {xgb_flag_rate_normal:.1%}" if xgb_flag_rate_normal is not None else "  (no normal samples)")
    print(f"  XGBoost flag rate on {len(susp_results)} true-suspicious user-days: {xgb_flag_rate_suspicious:.1%}" if xgb_flag_rate_suspicious is not None else "  (no suspicious samples)")
    print(
        "  (This reuses the already-deployed ~1%-FPR threshold; it is "
        "reported, not used to retune anything, per instruction.)"
    )

    perf = {
        "engine_load_time_sec": load_time,
        "total_predict_time_sec": predict_time,
        "avg_predict_time_sec": predict_time / max(1, len(results)),
        "process_rss_before_mb": mem_before,
        "process_rss_after_mb": mem_after,
        "traced_python_heap_peak_mb": peak / 1e6,
    }
    print(f"\nPerformance: engine load {load_time:.2f}s, {len(results)} predictions in {predict_time:.2f}s "
          f"({perf['avg_predict_time_sec']*1000:.1f}ms/prediction), RSS {mem_before:.0f}MB -> {mem_after:.0f}MB")

    n_with_email_evidence = sum(1 for r in results if r["email_evidence"])
    n_with_file_evidence = sum(1 for r in results if r["file_evidence"])
    print(f"Email evidence attached for {n_with_email_evidence}/{len(results)} user-days; file evidence for {n_with_file_evidence}/{len(results)}.")

    save_json(
        {
            "n_processed": len(results),
            "n_errors": len(errors),
            "errors": errors,
            "xgboost_flag_rate_on_true_normal": xgb_flag_rate_normal,
            "xgboost_flag_rate_on_true_suspicious": xgb_flag_rate_suspicious,
            "performance": perf,
            "n_with_email_evidence": n_with_email_evidence,
            "n_with_file_evidence": n_with_file_evidence,
            "shared_provenance_reminder": (
                "This test uses raw CERT r4.2 user-days that are, by "
                "sample construction, the same rows already present in "
                "the HF training data. It is a pipeline-mechanics and "
                "feature-compatibility test, not independent external "
                "validation of model generalization."
            ),
            "results": results,
        },
        REPORTS_DIR / "detection_pipeline_results_raw.json",
    )
    print("\nSaved reports/detection_pipeline_results_raw.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
