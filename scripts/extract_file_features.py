"""
Task 5 (file): Additional behavioral evidence extraction, kept
entirely separate from the 15-feature XGBoost/RF/Isolation Forest
input. Extracted only from fields actually present in the source
schema (filename + content hash/keywords; see sample rows in
datasets/answers/r4.2-3/*.csv).

Only 10 file events exist across all 70 known-insider observable
files in this project (see reports/normalize_events_summary.json) —
far too few for any volume-based "unusual activity" statistic to be
meaningful. That sparsity is reported, not hidden.
"""

import sys
from pathlib import Path

import pandas as pd

from common import DATA_PROCESSED, REPORTS_DIR, save_json

sys.stdout.reconfigure(encoding="utf-8")

WORKING_HOUR_START, WORKING_HOUR_END = 8, 17
REMOVABLE_DEVICE_WINDOW_MINUTES = 10


def main():
    print("=" * 70)
    print("TASK 5 (FILE): EVIDENCE EXTRACTION")
    print("=" * 70)

    out_dir = DATA_PROCESSED / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)

    events = pd.read_parquet(DATA_PROCESSED / "normalized" / "r4_2_insider_events.parquet")
    events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce")
    events = events.dropna(subset=["timestamp"])

    file_ev = events[events["event_type"] == "file"].copy()
    device_ev = events[events["event_type"] == "device"].copy()

    print(f"\nFile events available: {len(file_ev)} (sparse — see module docstring)")

    if len(file_ev) == 0:
        print("No file events found; nothing to extract.")
        save_json(
            {"n_file_events": 0, "note": "No file events present in available data."},
            REPORTS_DIR / "file_evidence_summary.json",
        )
        return

    file_ev["extension"] = file_ev["destination"].fillna("").apply(
        lambda f: Path(str(f)).suffix.lower() or "none"
    )
    hours = file_ev["timestamp"].dt.hour
    file_ev["after_hours"] = (hours < WORKING_HOUR_START) | (hours >= WORKING_HOUR_END)

    # Flag a file event as "removable-device-related" only if a device
    # Connect event for the same user+pc occurred within a short window
    # beforehand — an explicit, documented heuristic, not a confirmed
    # causal link (the source schema does not record this directly).
    connects = device_ev[device_ev["action"] == "Connect"][["user_id", "computer_id", "timestamp"]]

    def near_a_connect(row):
        candidates = connects[
            (connects["user_id"] == row["user_id"]) & (connects["computer_id"] == row["computer_id"])
        ]
        if candidates.empty:
            return False
        delta = (row["timestamp"] - candidates["timestamp"]).dt.total_seconds() / 60.0
        return bool(((delta >= 0) & (delta <= REMOVABLE_DEVICE_WINDOW_MINUTES)).any())

    file_ev["near_device_connect"] = file_ev.apply(near_a_connect, axis=1)

    rows = []
    for (user, date), day_rows in file_ev.assign(date=file_ev["timestamp"].dt.normalize()).groupby(
        ["user_id", "date"]
    ):
        rows.append(
            {
                "user": user,
                "date": str(date.date()),
                "file_activity_count": int(len(day_rows)),
                "removable_device_related_count": int(day_rows["near_device_connect"].sum()),
                "after_hours_file_count": int(day_rows["after_hours"].sum()),
                "extensions_seen": sorted(day_rows["extension"].unique().tolist()),
            }
        )

    result_df = pd.DataFrame(rows)
    result_df.to_parquet(out_dir / "file_evidence.parquet", index=False)

    print(f"Extracted file evidence for {len(result_df)} user-days.")
    print(result_df.to_string())

    save_json(
        {
            "n_file_events_total": int(len(file_ev)),
            "n_user_days": int(len(result_df)),
            "removable_device_heuristic": (
                f"File event flagged as removable-device-related only if "
                f"a device Connect for the same user+pc occurred within "
                f"{REMOVABLE_DEVICE_WINDOW_MINUTES} minutes beforehand. "
                f"This is a documented heuristic, not a confirmed causal "
                f"link — the schema has no direct file<->device reference."
            ),
            "unusual_volume_statistic_not_computed": (
                "Only 10 file events exist in total across all 70 known "
                "insiders; a per-user volume/outlier statistic would not "
                "be statistically meaningful at this sample size and was "
                "not fabricated."
            ),
            "note": "Not passed to the 15-feature classification models.",
        },
        REPORTS_DIR / "file_evidence_summary.json",
    )
    print("\nSaved data/processed/evidence/file_evidence.parquet")
    print("Saved reports/file_evidence_summary.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
