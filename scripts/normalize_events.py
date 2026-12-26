"""
Task 3: Normalize the only raw-ish CERT r4.2 data actually present in
this project — the per-insider "detailed incident observable" CSVs in
datasets/answers/r4.2-1/, r4.2-2/, r4.2-3/ — into a common event
schema.

These are NOT the full general-population raw logs (logon.csv,
device.csv, http.csv, email.csv, file.csv do not exist anywhere in
this project — see reports/raw_cert_analysis.md). They cover only the
70 known r4.2 insiders' flagged observable events. This script
normalizes exactly what exists; it does not fabricate or extrapolate
missing general-population data.
"""

import sys
import glob
import csv
from pathlib import Path

import pandas as pd

from common import DATA_PROCESSED, REPORTS_DIR, save_json

sys.stdout.reconfigure(encoding="utf-8")

ANSWERS_DIR = Path(__file__).resolve().parent.parent / "datasets" / "answers"
NORMALIZED_DIR = DATA_PROCESSED / "normalized"

# Column layouts observed by direct inspection of the actual files.
# No header row exists in the source CSVs.
COLUMN_LAYOUTS = {
    "logon": ["event_type", "event_id", "timestamp", "user_id", "computer_id", "action"],
    "device": ["event_type", "event_id", "timestamp", "user_id", "computer_id", "action"],
    "http": ["event_type", "event_id", "timestamp", "user_id", "computer_id", "url", "content_keywords"],
    "email": [
        "event_type", "event_id", "timestamp", "user_id", "computer_id",
        "to", "cc", "bcc", "from", "size", "attachment_count", "content_keywords",
    ],
    "file": ["event_type", "event_id", "timestamp", "user_id", "computer_id", "filename", "content_hash_or_keywords"],
}


def parse_observable_file(path):
    """Parse one per-insider CSV into normalized event dicts."""
    records = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            event_type = row[0]
            layout = COLUMN_LAYOUTS.get(event_type)

            if layout is None:
                # Unknown event type: keep raw, flag it rather than
                # silently dropping or misparsing it.
                records.append(
                    {
                        "event_id": None,
                        "timestamp": None,
                        "user_id": None,
                        "computer_id": None,
                        "event_type": event_type,
                        "action": None,
                        "source": str(path.name),
                        "destination": None,
                        "metadata": {"unparsed_row": row, "reason": "unknown event_type"},
                    }
                )
                continue

            # Rows may have more fields than the layout (free-text
            # content can itself contain commas is not expected here
            # since this is a real CSV reader, but content fields are
            # long; tolerate extra trailing fields by joining them).
            values = row[: len(layout) - 1] + [",".join(row[len(layout) - 1 :])] if len(row) > len(layout) else row + [None] * (len(layout) - len(row))
            parsed = dict(zip(layout, values))

            action = None
            destination = None
            metadata = {}

            if event_type in ("logon", "device"):
                action = parsed.get("action")
            elif event_type == "http":
                action = "visit"
                destination = parsed.get("url")
                metadata = {"content_keywords": parsed.get("content_keywords")}
            elif event_type == "email":
                action = "send"
                destination = parsed.get("to")
                metadata = {
                    "cc": parsed.get("cc"),
                    "bcc": parsed.get("bcc"),
                    "from": parsed.get("from"),
                    "size": parsed.get("size"),
                    "attachment_count": parsed.get("attachment_count"),
                }
            elif event_type == "file":
                action = "access"
                destination = parsed.get("filename")
                metadata = {"content_hash_or_keywords": parsed.get("content_hash_or_keywords")}

            records.append(
                {
                    "event_id": parsed.get("event_id"),
                    "timestamp": parsed.get("timestamp"),
                    "user_id": parsed.get("user_id"),
                    "computer_id": parsed.get("computer_id"),
                    "event_type": event_type,
                    "action": action,
                    "source": str(path.name),
                    "destination": destination,
                    "metadata": metadata,
                }
            )
    return records


def main():
    print("=" * 70)
    print("TASK 3: NORMALIZE AVAILABLE RAW CERT EVENT DATA")
    print("=" * 70)

    NORMALIZED_DIR.mkdir(parents=True, exist_ok=True)

    files = sorted(glob.glob(str(ANSWERS_DIR / "r4.2-*" / "*.csv")))
    print(f"\nFound {len(files)} per-insider observable files under r4.2-*/ ")

    all_records = []
    per_file_counts = {}
    unknown_type_count = 0

    for path in files:
        path = Path(path)
        records = parse_observable_file(path)
        all_records.extend(records)
        per_file_counts[path.name] = len(records)
        unknown_type_count += sum(
            1 for r in records if r["metadata"].get("reason") == "unknown event_type"
            if isinstance(r["metadata"], dict)
        )

    df = pd.DataFrame(all_records)
    df["metadata"] = df["metadata"].apply(lambda m: str(m))

    print(f"Total normalized events: {len(df)}")
    print(f"Event type distribution:\n{df['event_type'].value_counts()}")
    print(f"Unknown event types encountered: {unknown_type_count}")

    out_path = NORMALIZED_DIR / "r4_2_insider_events.parquet"
    df.to_parquet(out_path, index=False)
    print(f"\nSaved {out_path} ({out_path.stat().st_size / 1e3:.1f} KB)")

    summary = {
        "source": "datasets/answers/r4.2-1/, r4.2-2/, r4.2-3/ (known-insider observable extracts only)",
        "n_files": len(files),
        "n_events_total": int(len(df)),
        "event_type_distribution": df["event_type"].value_counts().to_dict(),
        "per_file_event_counts": per_file_counts,
        "unknown_event_types": int(unknown_type_count),
        "schema": list(df.columns),
        "limitation": (
            "This covers only the flagged observable events for the 70 "
            "known r4.2 insiders, not the general user population's "
            "full activity logs. See reports/raw_cert_analysis.md and "
            "reports/feature_mapping.md for why this cannot be used for "
            "valid daily feature aggregation."
        ),
    }
    save_json(summary, REPORTS_DIR / "normalize_events_summary.json")
    print("Saved reports/normalize_events_summary.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
