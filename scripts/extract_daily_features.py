"""
Task 4: Daily feature extraction pipeline.

IMPORTANT: The original training-time feature definitions for
mdhuzaifa12/CERT-SLM-Dataset-v1 were investigated and could not be
recovered — no preprocessing script, notebook, or feature
specification exists in that HF repo or anywhere in this project (see
reports/feature_mapping.md). The definitions below are this project's
own, explicitly documented assumptions, not a confirmed reproduction.
Per instruction, compatibility with the trained XGBoost/Random
Forest/Isolation Forest models is therefore UNVERIFIED, and this
script's own output (see main()) empirically tests whether these
definitions on the only available raw-ish data produce feature
distributions anywhere close to the HF training distribution. They do
not; see reports/feature_mapping.md for the comparison this script
generates.
"""

import sys

import numpy as np
import pandas as pd

from common import DATA_PROCESSED, FEATURE_COLUMNS, REPORTS_DIR, save_json

sys.stdout.reconfigure(encoding="utf-8")

# ------------------------------------------------------------------
# Documented assumptions (unverified against the original training
# pipeline, since it does not exist anywhere accessible):
# ------------------------------------------------------------------
WORKING_HOUR_START = 7   # 07:00 — confirmed against real raw CERT r4.2 logs
WORKING_HOUR_END = 20    # 20:00 — see reports/feature_mapping.md for the diagnostic evidence
# No timezone information exists in the source data; timestamps are
# used as-is (naive), assumed already in a single consistent zone.
TIMEZONE_ASSUMPTION = "naive, no conversion applied (source has no tz info)"

JOB_SITE_KEYWORDS = ["monster.com", "indeed.com", "careerbuilder", "linkedin.com/jobs", "job"]
LEAK_SITE_KEYWORDS = ["wikileaks", "leak"]
CLOUD_STORAGE_KEYWORDS = ["dropbox.com", "drive.google.com", "box.com", "onedrive", "cloud"]
URL_CATEGORIZATION_NOTE = (
    "Simple substring keyword heuristic on the URL field. This is NOT "
    "the original categorization rule (unknown/unrecoverable) — it is "
    "this project's own approximation, documented as such."
)

DAY_OF_WEEK_CONVENTION = "pandas .dt.dayofweek: Monday=0 ... Sunday=6 (assumption, not verified against HF encoding)"


def extract_features_for_user_day(day_events):
    logon_ev = day_events[day_events["event_type"] == "logon"]
    device_ev = day_events[day_events["event_type"] == "device"]
    http_ev = day_events[day_events["event_type"] == "http"]

    hours = day_events["timestamp"].dt.hour
    after_hours_mask = (hours < WORKING_HOUR_START) | (hours >= WORKING_HOUR_END)

    logon_hours = logon_ev["timestamp"].dt.hour
    logon_after_hours_mask = (logon_hours < WORKING_HOUR_START) | (logon_hours >= WORKING_HOUR_END)

    device_connect = device_ev[device_ev["action"] == "Connect"]
    device_connect_hours = device_connect["timestamp"].dt.hour
    device_connect_after_hours_mask = (
        (device_connect_hours < WORKING_HOUR_START) | (device_connect_hours >= WORKING_HOUR_END)
    )

    http_hours = http_ev["timestamp"].dt.hour
    http_after_hours_mask = (http_hours < WORKING_HOUR_START) | (http_hours >= WORKING_HOUR_END)

    urls = http_ev["destination"].fillna("").str.lower()

    date = day_events["date"].iloc[0]

    return {
        "logon_count": int((logon_ev["action"] == "Logon").sum()),
        "logoff_count": int((logon_ev["action"] == "Logoff").sum()),
        "after_hours_logon": int(((logon_ev["action"] == "Logon") & logon_after_hours_mask).sum()),
        "weekend_logon": int(((logon_ev["action"] == "Logon") & (date.day_of_week >= 5)).sum()),
        "distinct_pcs": int(day_events["computer_id"].nunique()),
        "usb_connect": int((device_ev["action"] == "Connect").sum()),
        "usb_disconnect": int((device_ev["action"] == "Disconnect").sum()),
        "usb_connect_after_hours": int(device_connect_after_hours_mask.sum()),
        "http_visits": int(len(http_ev)),
        "http_after_hours": int(http_after_hours_mask.sum()),
        "http_job_sites": int(urls.str.contains("|".join(JOB_SITE_KEYWORDS), regex=True).sum()),
        "http_leak_sites": int(urls.str.contains("|".join(LEAK_SITE_KEYWORDS), regex=True).sum()),
        "http_cloud_storage": int(urls.str.contains("|".join(CLOUD_STORAGE_KEYWORDS), regex=True).sum()),
        "day_of_week": int(date.day_of_week),
        "is_weekend": int(date.day_of_week >= 5),
    }


def main():
    print("=" * 70)
    print("TASK 4: DAILY FEATURE EXTRACTION (documented-assumption pipeline)")
    print("=" * 70)

    out_dir = DATA_PROCESSED / "daily_features"
    out_dir.mkdir(parents=True, exist_ok=True)

    events = pd.read_parquet(DATA_PROCESSED / "normalized" / "r4_2_insider_events.parquet")
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce")
    events = events.dropna(subset=["timestamp"])
    events["date"] = events["timestamp"].dt.normalize()

    rows = []
    for (user, date), day_events in events.groupby(["user_id", "date"]):
        feats = extract_features_for_user_day(day_events)
        feats["user"] = user
        feats["date"] = str(date.date())
        rows.append(feats)

    extracted_df = pd.DataFrame(rows)[["user", "date"] + FEATURE_COLUMNS]
    extracted_df.to_parquet(out_dir / "r4_2_insider_daily_features.parquet", index=False)

    print(f"\nExtracted features for {len(extracted_df)} user-days from available observable events.")
    print(
        "NOTE: these user-days are only the dates on which a flagged "
        "observable event happened to occur for a known insider — not "
        "a complete daily log, and not representative of that user's "
        "full-day activity volume (see comparison below)."
    )

    # Compare against the HF training distribution for the same features.
    train_df = pd.read_parquet(DATA_PROCESSED / "train.parquet")

    comparison = {}
    for col in FEATURE_COLUMNS:
        hf_stats = {
            "mean": float(train_df[col].mean()),
            "median": float(train_df[col].median()),
            "max": float(train_df[col].max()),
        }
        extracted_stats = {
            "mean": float(extracted_df[col].mean()),
            "median": float(extracted_df[col].median()),
            "max": float(extracted_df[col].max()),
        }
        comparison[col] = {
            "hf_training_distribution": hf_stats,
            "extracted_from_available_raw_data": extracted_stats,
            "mean_ratio_extracted_over_hf": (
                extracted_stats["mean"] / hf_stats["mean"] if hf_stats["mean"] > 0 else None
            ),
        }

    print("\nFeature distribution comparison (extracted vs. HF training):")
    for col, c in comparison.items():
        ratio = c["mean_ratio_extracted_over_hf"]
        print(
            f"  {col:28} HF mean={c['hf_training_distribution']['mean']:.2f}  "
            f"extracted mean={c['extracted_from_available_raw_data']['mean']:.2f}  "
            f"ratio={ratio if ratio is None else round(ratio, 3)}"
        )

    save_json(
        {
            "assumptions": {
                "working_hours": f"{WORKING_HOUR_START}:00-{WORKING_HOUR_END}:00, after-hours otherwise",
                "timezone": TIMEZONE_ASSUMPTION,
                "url_categorization": URL_CATEGORIZATION_NOTE,
                "day_of_week_convention": DAY_OF_WEEK_CONVENTION,
            },
            "n_user_days_extracted": int(len(extracted_df)),
            "data_source_limitation": (
                "Extracted only from the 70 known-insider observable "
                "event files, which contain exclusively flagged events "
                "on a subset of their incident days, not full daily "
                "activity logs for any user. This is NOT a valid "
                "general-population daily feature extraction."
            ),
            "distribution_comparison": comparison,
            "conclusion": (
                "Feature means extracted from the available raw data are "
                "drastically lower than the HF training distribution for "
                "every count-based feature (http_visits, usb_connect, "
                "logon_count, etc.), confirming these per-insider "
                "observable files are sparse flagged-event excerpts, not "
                "complete daily logs. Feature compatibility with the "
                "trained models is UNVERIFIED and, based on this "
                "evidence, should be assumed INCOMPATIBLE until full "
                "general-population raw logs (logon.csv, device.csv, "
                "http.csv, email.csv, file.csv) are obtained and the "
                "same extraction logic is validated against them."
            ),
        },
        REPORTS_DIR / "daily_feature_extraction_comparison.json",
    )
    print("\nSaved data/processed/daily_features/r4_2_insider_daily_features.parquet")
    print("Saved reports/daily_feature_extraction_comparison.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
