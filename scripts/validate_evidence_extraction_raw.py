"""
Task 3 (this phase): Validate scripts/extract_email_features.py and
scripts/extract_file_features.py's logic against the complete raw
email.csv and file.csv now available, for a bounded set of users
confirmed present in the r4.2 raw population.

"Previously unseen recipient domains" and any other historical
feature is computed using only events strictly BEFORE the evaluated
date for that user, scanning each user's complete available history
first — never events on or after the evaluated day.

Email and file evidence remain separate from the 15-feature
XGBoost/Random Forest/Isolation Forest model input; nothing here is
passed to those models.
"""

import sys
import time
from pathlib import Path

import pandas as pd

from common import DATA_PROCESSED, REPORTS_DIR, RANDOM_SEED, save_json

sys.stdout.reconfigure(encoding="utf-8")

RAW_DIR = Path(__file__).resolve().parent.parent / "datasets" / "r4.2"
N_TARGET_USERS = 15
WORKING_HOUR_START, WORKING_HOUR_END = 8, 17
INTERNAL_DOMAIN = "dtaa.com"
EMAIL_CHUNKSIZE = 500_000
FILE_CHUNKSIZE = 200_000


def pick_target_users():
    r42_users = pd.read_csv(RAW_DIR / "logon.csv", usecols=["user"])["user"].unique()
    test_df = pd.read_parquet(DATA_PROCESSED / "test.parquet")
    candidates = test_df[test_df["user"].isin(r42_users)]["user"].unique()
    rng_users = sorted(candidates.tolist())[:N_TARGET_USERS]
    return rng_users


def scan_filtered(filename, target_users, chunksize):
    path = RAW_DIR / filename
    matches = []
    t0 = time.time()
    n_scanned = 0
    for chunk in pd.read_csv(path, chunksize=chunksize):
        n_scanned += len(chunk)
        sub = chunk[chunk["user"].isin(target_users)]
        if len(sub):
            matches.append(sub)
    elapsed = time.time() - t0
    result = pd.concat(matches, ignore_index=True) if matches else pd.DataFrame()
    print(f"  {filename}: scanned {n_scanned:,} rows in {elapsed:.1f}s, matched {len(result)} rows for {len(target_users)} target users")
    return result, elapsed, n_scanned


def domain_of(addr):
    if not addr or "@" not in str(addr):
        return None
    return str(addr).split("@")[-1].lower()


def main():
    print("=" * 70)
    print("TASK 3: EMAIL/FILE EVIDENCE VALIDATION AGAINST COMPLETE RAW LOGS")
    print("=" * 70)

    target_users = pick_target_users()
    print(f"\nTarget users ({len(target_users)}): {target_users}")

    out_dir = DATA_PROCESSED / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("\nScanning complete raw email.csv and file.csv for target users (full history, not a single date)...")
    email_df, email_time, email_scanned = scan_filtered("email.csv", target_users, EMAIL_CHUNKSIZE)
    file_df, file_time, file_scanned = scan_filtered("file.csv", target_users, FILE_CHUNKSIZE)

    perf = {
        "email_csv_scan_time_sec": email_time,
        "email_csv_rows_scanned": int(email_scanned),
        "file_csv_scan_time_sec": file_time,
        "file_csv_rows_scanned": int(file_scanned),
    }

    # ---------------- Email evidence (history-aware) ----------------
    email_df["date"] = pd.to_datetime(email_df["date"])
    email_df = email_df.sort_values("date")
    email_df["to_domain"] = email_df["to"].apply(
        lambda t: domain_of(str(t).split(";")[0]) if pd.notna(t) else None
    )
    email_df["is_external"] = email_df["to_domain"].notna() & (email_df["to_domain"] != INTERNAL_DOMAIN)
    hours = email_df["date"].dt.hour
    email_df["after_hours"] = (hours < WORKING_HOUR_START) | (hours >= WORKING_HOUR_END)
    email_df["day"] = email_df["date"].dt.normalize()

    email_rows = []
    seen_domains_per_user = {}
    for (user, day), day_rows in email_df.groupby(["user", "day"]):
        seen = seen_domains_per_user.setdefault(user, set())
        # Strictly-before-this-day history already accumulated in `seen`
        # from prior iterations (groups are processed in sorted date
        # order because email_df was sorted by date before grouping).
        day_domains = day_rows["to_domain"].dropna().unique().tolist()
        previously_unseen = [d for d in day_domains if d not in seen]
        email_rows.append(
            {
                "user": user,
                "date": str(day.date()),
                "total_emails_sent": int(len(day_rows)),
                "external_recipient_count": int(day_rows["is_external"].sum()),
                "total_attachment_count": float(pd.to_numeric(day_rows["attachments"], errors="coerce").fillna(0).sum()),
                "total_attachment_size": float(pd.to_numeric(day_rows["size"], errors="coerce").fillna(0).sum()),
                "after_hours_email_count": int(day_rows["after_hours"].sum()),
                "previously_unseen_recipient_domains": previously_unseen,
                "n_domains_seen_in_history_before_today": len(seen),
            }
        )
        seen.update(day_domains)  # update AFTER recording this day's novelty, so today's domains don't count as "already seen" for today

    email_result = pd.DataFrame(email_rows)
    email_result.to_parquet(out_dir / "email_evidence_raw_validated.parquet", index=False)
    print(f"\nEmail evidence: {len(email_result)} user-days from {len(email_df)} real raw events (full history scan, not the sparse answer-file excerpts)")

    # ---------------- File evidence ----------------
    file_result = pd.DataFrame()
    if len(file_df):
        file_df["date"] = pd.to_datetime(file_df["date"])
        file_df["ext"] = file_df["filename"].fillna("").apply(lambda f: Path(str(f)).suffix.lower() or "none")
        hours = file_df["date"].dt.hour
        file_df["after_hours"] = (hours < WORKING_HOUR_START) | (hours >= WORKING_HOUR_END)
        file_df["day"] = file_df["date"].dt.normalize()

        # readme.txt confirms: "Each [file.csv] entry represents a file
        # copy to a removable media device" — every file.csv row IS
        # removable-device activity by definition, so the earlier
        # heuristic (correlating with a nearby device Connect event) is
        # superseded by this documented fact for file.csv specifically.
        file_rows = []
        for (user, day), day_rows in file_df.groupby(["user", "day"]):
            file_rows.append(
                {
                    "user": user,
                    "date": str(day.date()),
                    "file_activity_count": int(len(day_rows)),
                    "removable_device_related_count": int(len(day_rows)),  # all of them, by schema definition
                    "after_hours_file_count": int(day_rows["after_hours"].sum()),
                    "extensions_seen": sorted(day_rows["ext"].unique().tolist()),
                }
            )
        file_result = pd.DataFrame(file_rows)
        file_result.to_parquet(out_dir / "file_evidence_raw_validated.parquet", index=False)

    print(f"File evidence: {len(file_result)} user-days from {len(file_df)} real raw events")

    save_json(
        {
            "target_users": target_users,
            "performance": perf,
            "n_email_events_scanned_rows_total": int(email_scanned),
            "n_email_events_matched": int(len(email_df)),
            "n_email_user_days": int(len(email_result)),
            "n_file_events_matched": int(len(file_df)),
            "n_file_user_days": int(len(file_result)),
            "schema_correction": (
                "readme.txt confirms every file.csv row is a removable-"
                "media file copy by definition. The previous heuristic "
                "('near_device_connect', used on the sparse answer-file "
                "data) is superseded for complete raw file.csv data: "
                "removable_device_related_count now simply equals "
                "file_activity_count for file.csv rows."
            ),
            "history_handling": (
                "previously_unseen_recipient_domains for a given day is "
                "computed using only domains seen strictly before that "
                "day (per-user running set built in chronological order); "
                "today's own domains are added to the seen-set only after "
                "that day's novelty is recorded, so same-day repeats "
                "within one day are not falsely counted as 'previously "
                "unseen' from a future day's perspective."
            ),
            "kept_separate_from_15_feature_model": True,
        },
        REPORTS_DIR / "evidence_extraction_raw_validation.json",
    )
    print("\nSaved data/processed/evidence/email_evidence_raw_validated.parquet")
    print("Saved data/processed/evidence/file_evidence_raw_validated.parquet")
    print("Saved reports/evidence_extraction_raw_validation.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
