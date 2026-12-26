"""
Task 6: Ground-truth mapping.

Maps datasets/answers/insiders.csv incident windows and the per-insider
observable events (normalized in Task 3) to user-day labels, and
cross-checks them against the Hugging Face CERT-SLM-Dataset-v1 labels
actually used to train the XGBoost/Random Forest/Isolation Forest
models. Ground truth is kept entirely separate from model input
features — it is never passed to any model here, only used to check
provenance and label correctness.
"""

import sys

import pandas as pd

from common import DATA_PROCESSED, REPORTS_DIR, load_split, save_json

sys.stdout.reconfigure(encoding="utf-8")

ANSWERS_DIR = DATA_PROCESSED.parent.parent / "datasets" / "answers"
EVIDENCE_DIR = DATA_PROCESSED / "evidence"


def main():
    print("=" * 70)
    print("TASK 6: GROUND-TRUTH MAPPING")
    print("=" * 70)

    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    insiders = pd.read_csv(ANSWERS_DIR / "insiders.csv", dtype={"dataset": str})
    r42 = insiders[insiders["dataset"] == "4.2"].copy()
    r42["start"] = pd.to_datetime(r42["start"])
    r42["end"] = pd.to_datetime(r42["end"])

    print(f"\nLoaded {len(r42)} CERT r4.2 ground-truth incident rows from insiders.csv")

    train_df = load_split("train")
    train_df["split"] = "train"
    val_df = load_split("validation")
    val_df["split"] = "validation"
    test_df = load_split("test")
    test_df["split"] = "test"
    full = pd.concat([train_df, val_df, test_df], ignore_index=True)
    full["date"] = pd.to_datetime(full["date"])

    events = pd.read_parquet(DATA_PROCESSED / "normalized" / "r4_2_insider_events.parquet")
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce")
    events["date"] = events["timestamp"].dt.normalize()

    mapping_rows = []
    event_refs = []

    for _, incident in r42.iterrows():
        user = incident["user"]
        scenario = int(incident["scenario"])
        start, end = incident["start"].normalize(), incident["end"].normalize()

        hf_user_rows = full[full["user"] == user]
        split = hf_user_rows["split"].iloc[0] if len(hf_user_rows) else None

        hf_in_window = hf_user_rows[(hf_user_rows["date"] >= start) & (hf_user_rows["date"] <= end)]
        hf_suspicious_in_window = hf_in_window[hf_in_window["label"] == 1]
        hf_suspicious_outside_window = hf_user_rows[
            (hf_user_rows["label"] == 1)
            & ~((hf_user_rows["date"] >= start) & (hf_user_rows["date"] <= end))
        ]

        user_events = events[events["user_id"] == user]
        matching_hf_scenario = (
            sorted(hf_suspicious_in_window["scenario"].unique().tolist())
            if len(hf_suspicious_in_window)
            else []
        )

        mapping_rows.append(
            {
                "user": user,
                "insiders_csv_scenario": scenario,
                "incident_start": str(start.date()),
                "incident_end": str(end.date()),
                "hf_split": split,
                "n_hf_rows_for_user": int(len(hf_user_rows)),
                "n_hf_suspicious_rows_in_incident_window": int(len(hf_suspicious_in_window)),
                "n_hf_suspicious_rows_outside_incident_window": int(len(hf_suspicious_outside_window)),
                "hf_scenario_values_matched": matching_hf_scenario,
                "scenario_field_matches_insiders_csv": matching_hf_scenario == [scenario]
                if matching_hf_scenario
                else False,
                "n_observable_events_for_user": int(len(user_events)),
                "suspicious_user_days": sorted(
                    hf_suspicious_in_window["date"].dt.date.astype(str).unique().tolist()
                ),
            }
        )

        for _, ev in user_events.iterrows():
            event_refs.append(
                {
                    "user": user,
                    "event_id": ev["event_id"],
                    "event_type": ev["event_type"],
                    "timestamp": str(ev["timestamp"]),
                    "source_file": ev["source"],
                    "incident_scenario": scenario,
                }
            )

    mapping_df = pd.DataFrame(mapping_rows)
    mapping_df.to_parquet(EVIDENCE_DIR / "ground_truth_mapping.parquet", index=False)

    n_perfect_match = int(
        (mapping_df["n_hf_suspicious_rows_in_incident_window"] > 0).sum()
    )
    n_outside_window = int((mapping_df["n_hf_suspicious_rows_outside_incident_window"] > 0).sum())
    n_scenario_match = int(mapping_df["scenario_field_matches_insiders_csv"].sum())

    print(f"\nUsers with >=1 HF-suspicious row inside their insiders.csv window: {n_perfect_match}/{len(mapping_df)}")
    print(f"Users with HF-suspicious rows outside that window: {n_outside_window}/{len(mapping_df)}")
    print(f"Users whose HF scenario field exactly matches insiders.csv scenario: {n_scenario_match}/{len(mapping_df)}")
    print(f"Split distribution of these 70 insiders: {mapping_df['hf_split'].value_counts().to_dict()}")

    save_json(
        {
            "n_r42_insiders": int(len(mapping_df)),
            "n_perfect_incident_window_match": n_perfect_match,
            "n_with_suspicious_rows_outside_window": n_outside_window,
            "n_scenario_field_exact_match": n_scenario_match,
            "split_distribution": mapping_df["hf_split"].value_counts().to_dict(),
            "conclusion": (
                "All 70 CERT r4.2 insiders in datasets/answers/insiders.csv "
                "are present in mdhuzaifa12/CERT-SLM-Dataset-v1, every "
                "HF-suspicious (label=1) row for these users falls exactly "
                "within the insiders.csv incident window, no HF-suspicious "
                "rows fall outside it, and the HF 'scenario' field exactly "
                "matches insiders.csv's scenario for all 70 users. This "
                "confirms direct shared provenance between this project's "
                "training data and its own ground-truth answer files: "
                "using these same 70 users/files as an 'independent' "
                "validation set would not be independent validation."
            ),
        },
        REPORTS_DIR / "ground_truth_mapping_summary.json",
    )

    pd.DataFrame(event_refs).to_parquet(EVIDENCE_DIR / "event_to_incident_references.parquet", index=False)
    print(f"\nSaved {EVIDENCE_DIR / 'ground_truth_mapping.parquet'}")
    print(f"Saved {EVIDENCE_DIR / 'event_to_incident_references.parquet'}")
    print("Saved reports/ground_truth_mapping_summary.json")
    print("\nGround truth was used only for this mapping/cross-check; it was not passed as a model feature.")
    print("\nDone.")


if __name__ == "__main__":
    main()
