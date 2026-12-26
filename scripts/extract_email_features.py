"""
Task 5 (email): Additional behavioral evidence extraction, kept
entirely separate from the 15-feature XGBoost/RF/Isolation Forest
input. Extracted only from fields actually present in the source
schema (see datasets/answers/r4.2-2/*.csv sample rows).
"""

import sys

import pandas as pd

from common import DATA_PROCESSED, REPORTS_DIR, save_json

sys.stdout.reconfigure(encoding="utf-8")

WORKING_HOUR_START, WORKING_HOUR_END = 8, 17
INTERNAL_DOMAIN = "dtaa.com"  # observed in sample rows; the only internal domain seen in available data


def domain_of(addr):
    if not addr or "@" not in str(addr):
        return None
    return str(addr).split("@")[-1].lower()


def main():
    print("=" * 70)
    print("TASK 5 (EMAIL): EVIDENCE EXTRACTION")
    print("=" * 70)

    out_dir = DATA_PROCESSED / "evidence"
    out_dir.mkdir(parents=True, exist_ok=True)

    events = pd.read_parquet(DATA_PROCESSED / "normalized" / "r4_2_insider_events.parquet")
    email_ev = events[events["event_type"] == "email"].copy()
    email_ev["timestamp"] = pd.to_datetime(email_ev["timestamp"], errors="coerce")
    email_ev = email_ev.dropna(subset=["timestamp"])
    email_ev["date"] = email_ev["timestamp"].dt.normalize()

    print(f"\nEmail events available: {len(email_ev)}")

    if len(email_ev) == 0:
        print("No email events found; nothing to extract.")
        return

    # metadata was stringified in normalize_events.py; parse back out
    # the fields we need directly from the dataframe where possible.
    import ast

    def safe_meta(m):
        try:
            return ast.literal_eval(m)
        except (ValueError, SyntaxError):
            return {}

    email_ev["meta_parsed"] = email_ev["metadata"].apply(safe_meta)
    email_ev["from_addr"] = email_ev["meta_parsed"].apply(lambda m: m.get("from"))
    email_ev["to_addr"] = email_ev["destination"]
    email_ev["attachment_count"] = pd.to_numeric(
        email_ev["meta_parsed"].apply(lambda m: m.get("attachment_count")), errors="coerce"
    ).fillna(0)
    email_ev["size"] = pd.to_numeric(
        email_ev["meta_parsed"].apply(lambda m: m.get("size")), errors="coerce"
    ).fillna(0)
    email_ev["to_domain"] = email_ev["to_addr"].apply(domain_of)
    email_ev["is_external"] = email_ev["to_domain"].notna() & (email_ev["to_domain"] != INTERNAL_DOMAIN)

    hours = email_ev["timestamp"].dt.hour
    email_ev["after_hours"] = (hours < WORKING_HOUR_START) | (hours >= WORKING_HOUR_END)

    rows = []
    seen_domains_per_user = {}

    for (user, date), day_rows in email_ev.sort_values("timestamp").groupby(["user_id", "date"]):
        seen = seen_domains_per_user.setdefault(user, set())
        day_domains = day_rows["to_domain"].dropna().unique().tolist()
        previously_unseen = [d for d in day_domains if d not in seen]
        seen.update(day_domains)

        rows.append(
            {
                "user": user,
                "date": str(date.date()),
                "total_emails_sent": int(len(day_rows)),
                "external_recipient_count": int(day_rows["is_external"].sum()),
                "total_attachment_count": float(day_rows["attachment_count"].sum()),
                "total_attachment_size": float(day_rows["size"].sum()),
                "after_hours_email_count": int(day_rows["after_hours"].sum()),
                "previously_unseen_recipient_domains": previously_unseen,
            }
        )

    result_df = pd.DataFrame(rows)
    result_df.to_parquet(out_dir / "email_evidence.parquet", index=False)

    print(f"Extracted email evidence for {len(result_df)} user-days.")
    print(result_df.head(5).to_string())

    save_json(
        {
            "n_user_days": int(len(result_df)),
            "n_email_events": int(len(email_ev)),
            "internal_domain_assumption": INTERNAL_DOMAIN,
            "note": (
                "Extracted only from the 70 known-insider observable "
                "files (same limitation as Task 4): sparse, "
                "flagged-event excerpts, not complete daily email logs. "
                "Not passed to the 15-feature classification models."
            ),
        },
        REPORTS_DIR / "email_evidence_summary.json",
    )
    print("\nSaved data/processed/evidence/email_evidence.parquet")
    print("Saved reports/email_evidence_summary.json")
    print("\nDone.")


if __name__ == "__main__":
    main()
