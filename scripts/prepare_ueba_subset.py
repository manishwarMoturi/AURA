"""
Build the bounded CERT r4.2 subset used for the persistent-memory / UEBA
phase (Task 8).

* 16 employees: 4 known r4.2 insiders (scenarios 1, 1, 2, 3) + 12 users with
  no insider record. All are drawn from the HF *test/validation* splits so
  the existing XGBoost model never saw them during training.
* 60 consecutive calendar days per employee. Insider windows start 44 days
  before the first ground-truth suspicious day (so a 30-day baseline exists
  before the incident); normal users share 2010-08-02..2010-09-30.
* Raw logs are read with column selection and chunked / streamed reads
  (http.csv, 14.5 GB, is streamed with pyarrow and never loaded whole).
* The 15 model features reuse the exact, previously validated logic in
  validate_raw_feature_extraction.compute_features_for_day (07:00-20:00
  working hours, same URL keyword rules).
* Email / file evidence is computed from metadata only (recipient domains,
  counts, sizes, attachment counts, file extensions). No e-mail bodies,
  file contents, URLs, file names or addresses are kept in the output.
* "Previously unseen external domain" uses ALL of the employee's e-mail
  history strictly before the evaluated day (from 2010-01-02).
* Ground truth is written to a separate eval-only file and never joined
  into the feature records.

Outputs (data/processed/ueba_subset/):
  employees.parquet, daily_records.parquet, ground_truth_eval_only.parquet,
  manifest.json
"""

import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
import psutil
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.csv as pacsv

from common import DATA_PROCESSED, RANDOM_SEED
from validate_raw_feature_extraction import (
    CLOUD_STORAGE_KEYWORDS, JOB_SITE_KEYWORDS, LEAK_SITE_KEYWORDS, WORKING_HOUR_END, WORKING_HOUR_START,
    compute_features_for_day,
)

sys.stdout.reconfigure(encoding="utf-8")

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "datasets" / "r4.2"
OUT = DATA_PROCESSED / "ueba_subset"
DATE_FMT = "%m/%d/%Y %H:%M:%S"
INTERNAL_DOMAIN = "dtaa.com"
REF_CAP = 20  # max source-event ids kept per stream per day

INSIDERS = ["BTL0226", "BDV0168", "CCL0068", "BBS0039"]
N_NORMAL = 12
WINDOW_DAYS = 60
INSIDER_LEAD_DAYS = 44
NORMAL_WINDOW_START = pd.Timestamp("2010-08-02")

proc = psutil.Process()


def rss_mb():
    return proc.memory_info().rss / 2**20


def after_hours(ts: pd.Series) -> pd.Series:
    h = ts.dt.hour
    return (h < WORKING_HOUR_START) | (h >= WORKING_HOUR_END)


def select_employees():
    gt = pd.read_parquet(DATA_PROCESSED / "evidence" / "ground_truth_mapping.parquet")
    gt = gt[gt.user.isin(INSIDERS)].copy()
    windows, truth = {}, []
    for _, r in gt.iterrows():
        days = sorted(pd.to_datetime(r.suspicious_user_days))
        start = days[0] - pd.Timedelta(days=INSIDER_LEAD_DAYS)
        windows[r.user] = (start, start + pd.Timedelta(days=WINDOW_DAYS - 1))
        truth += [{"user": r.user, "date": d.date().isoformat(), "label": 1,
                   "scenario": int(r.insiders_csv_scenario)} for d in days]

    logon_users = set(pd.read_csv(RAW / "logon.csv", usecols=["user"])["user"].unique())
    all_insiders = set(pd.read_csv(ROOT / "datasets" / "answers" / "insiders.csv", dtype={"dataset": str})["user"])
    test = pd.read_parquet(DATA_PROCESSED / "test.parquet", columns=["user", "date", "label"])
    test["date"] = pd.to_datetime(test["date"])
    end = NORMAL_WINDOW_START + pd.Timedelta(days=WINDOW_DAYS - 1)
    in_win = test[(test.date >= NORMAL_WINDOW_START) & (test.date <= end)]
    active = in_win.groupby("user").size()
    pool = sorted(u for u in active[active >= 30].index
                  if u in logon_users and u not in all_insiders and in_win[in_win.user == u].label.max() == 0)
    rng = np.random.default_rng(RANDOM_SEED)
    normal = sorted(rng.choice(pool, size=N_NORMAL, replace=False).tolist())
    for u in normal:
        windows[u] = (NORMAL_WINDOW_START, end)
    return windows, pd.DataFrame(truth), len(pool)


def filter_window(df, windows):
    lo = df["user"].map(lambda u: windows[u][0])
    hi = df["user"].map(lambda u: windows[u][1] + pd.Timedelta(days=1))
    return df[(df["ts"] >= lo) & (df["ts"] < hi)]


def read_small(name, usecols, users, windows, chunksize=None):
    t0 = time.time()
    parts, n = [], 0
    it = pd.read_csv(RAW / name, usecols=usecols, chunksize=chunksize) if chunksize else [pd.read_csv(RAW / name, usecols=usecols)]
    for ch in it:
        n += len(ch)
        ch = ch[ch["user"].isin(users)].copy()
        if len(ch):
            ch["ts"] = pd.to_datetime(ch["date"], format=DATE_FMT)
            parts.append(ch)
    df = pd.concat(parts, ignore_index=True)
    stats = {"rows_scanned": n, "rows_for_users": len(df), "sec": round(time.time() - t0, 1)}
    return df, stats


def stream_http(users, windows):
    """Stream http.csv with pyarrow, keeping only target users / window rows."""
    t0 = time.time()
    user_arr = pa.array(sorted(users))
    opts = pacsv.ConvertOptions(include_columns=["id", "date", "user", "pc", "url"],
                                column_types={c: pa.string() for c in ["id", "date", "user", "pc", "url"]})
    reader = pacsv.open_csv(RAW / "http.csv", read_options=pacsv.ReadOptions(block_size=64 << 20),
                            convert_options=opts)
    parts, n, peak = [], 0, rss_mb()
    for batch in reader:
        n += batch.num_rows
        mask = pc.is_in(batch.column("user"), value_set=user_arr)
        sub = batch.filter(mask)
        if sub.num_rows:
            df = sub.to_pandas()
            df["ts"] = pd.to_datetime(df["date"], format=DATE_FMT)
            df = filter_window(df, windows)
            if len(df):
                parts.append(df)
        peak = max(peak, rss_mb())
    df = pd.concat(parts, ignore_index=True)
    return df, {"rows_scanned": n, "rows_kept": len(df), "sec": round(time.time() - t0, 1),
                "peak_rss_mb_during_scan": round(peak, 1)}


def recipient_domains(row) -> list[str]:
    out = []
    for col in ("to", "cc", "bcc"):
        v = row.get(col)
        if isinstance(v, str) and v:
            for addr in v.split(";"):
                if "@" in addr:
                    out.append(addr.rsplit("@", 1)[1].strip().lower())
    return out


def email_evidence(email_df, windows):
    """Per user-day email evidence; novelty uses strictly earlier history."""
    email_df = email_df.sort_values("ts")
    email_df["domains"] = email_df.apply(recipient_domains, axis=1)
    email_df["day"] = email_df["ts"].dt.normalize()
    email_df["after_hours"] = after_hours(email_df["ts"])
    out = {}
    for user, g in email_df.groupby("user"):
        seen_external: set = set()
        first_day = g["day"].min()
        lo, hi = windows[user]
        for day, d in g.groupby("day"):
            ext_domains_today = []
            n_ext_recipients, n_emails_ext = 0, 0
            for doms in d["domains"]:
                ext = [x for x in doms if x != INTERNAL_DOMAIN]
                n_ext_recipients += len(ext)
                n_emails_ext += int(bool(ext))
                ext_domains_today += ext
            new_ext = {x for x in ext_domains_today if x not in seen_external}
            if lo <= day <= hi:
                out[(user, day.date().isoformat())] = {
                    "emails_sent": int(len(d)),
                    "total_recipients": int(sum(len(x) for x in d["domains"])),
                    "external_recipient_count": int(n_ext_recipients),
                    "emails_with_external_recipients": int(n_emails_ext),
                    "attachment_count": int(pd.to_numeric(d["attachments"], errors="coerce").fillna(0).sum()),
                    "total_size_bytes": int(pd.to_numeric(d["size"], errors="coerce").fillna(0).sum()),
                    "after_hours_email_count": int(d["after_hours"].sum()),
                    "new_external_domain_count": int(len(new_ext)),
                    "email_history_days_before": int((day - first_day).days),
                    "_ids_external": d.loc[d["domains"].map(lambda x: any(y != INTERNAL_DOMAIN for y in x)), "id"].tolist()[:REF_CAP],
                }
            seen_external.update(ext_domains_today)  # updated AFTER today's novelty is recorded
    return out


def file_evidence(file_df):
    out = {}
    file_df = file_df.copy()
    file_df["day"] = file_df["ts"].dt.normalize()
    file_df["ext"] = file_df["filename"].fillna("").map(lambda f: (Path(f).suffix.lower() or "none"))
    file_df["after_hours"] = after_hours(file_df["ts"])
    for (user, day), d in file_df.groupby(["user", "day"]):
        out[(user, day.date().isoformat())] = {
            "removable_media_file_copies": int(len(d)),  # readme: every file.csv row is a copy to removable media
            "after_hours_file_copies": int(d["after_hours"].sum()),
            "extension_counts": {k: int(v) for k, v in d["ext"].value_counts().sort_index().items()},
            "_ids": d["id"].tolist()[:REF_CAP],
        }
    return out


EMPTY_EMAIL = {"emails_sent": 0, "total_recipients": 0, "external_recipient_count": 0,
               "emails_with_external_recipients": 0, "attachment_count": 0, "total_size_bytes": 0,
               "after_hours_email_count": 0, "new_external_domain_count": 0}
EMPTY_FILE = {"removable_media_file_copies": 0, "after_hours_file_copies": 0, "extension_counts": {}}


def scan_raw(users, windows, log=print):
    """Read every raw stream once for `users`, restricted to their windows
    (e-mail keeps all earlier history for novelty). Returns frames + scan stats."""
    stats = {}
    logon, stats["logon.csv"] = read_small("logon.csv", ["id", "date", "user", "pc", "activity"], users, windows,
                                           chunksize=1_000_000)
    logon = filter_window(logon, windows)
    device, stats["device.csv"] = read_small("device.csv", ["id", "date", "user", "pc", "activity"], users, windows,
                                             chunksize=1_000_000)
    device = filter_window(device, windows)
    files, stats["file.csv"] = read_small("file.csv", ["id", "date", "user", "pc", "filename"], users, windows,
                                          chunksize=200_000)
    files = filter_window(files, windows)
    email, stats["email.csv"] = read_small("email.csv", ["id", "date", "user", "to", "cc", "bcc", "size", "attachments"],
                                           users, windows, chunksize=500_000)
    # keep full earlier history for novelty; drop anything after the window
    email = email[email["ts"] < email["user"].map(lambda u: windows[u][1] + pd.Timedelta(days=1))]
    log(f"Small/medium files read. RSS {rss_mb():.0f} MB. {json.dumps(stats)}")
    log("Streaming http.csv (14.5 GB) ...")
    http, stats["http.csv"] = stream_http(users, windows)
    log(f"  {stats['http.csv']}")
    return logon, device, files, email, http, stats


def build_daily_records(users, windows, logon, device, files, email, http):
    """One record per user and calendar day in the window (the shared,
    validated feature logic); returns (employee rows, daily rows)."""
    em = email_evidence(email, windows)
    fe = file_evidence(files)

    for df in (logon, device, http):
        df["day"] = df["ts"].dt.normalize()
    lg, dv, ht = (dict(tuple(df.groupby(["user", "day"]))) for df in (logon, device, http))
    empty_l = logon.iloc[0:0]
    empty_d = device.iloc[0:0]
    empty_h = http.iloc[0:0]

    ldap_cache = {}
    emp_rows, rows = [], []
    for u in users:
        lo, hi = windows[u]
        snap = f"{lo.year}-{lo.month:02d}.csv"
        if snap not in ldap_cache:
            ldap_cache[snap] = pd.read_csv(RAW / "LDAP" / snap).set_index("user_id")
        rec = ldap_cache[snap].loc[u] if u in ldap_cache[snap].index else None
        emp_rows.append({"source_user_id": u, "role": None if rec is None else rec["role"],
                         "department": None if rec is None else str(rec["department"]),
                         "business_unit": None if rec is None else str(rec["business_unit"]),
                         "functional_unit": None if rec is None else str(rec["functional_unit"]),
                         "team": None if rec is None else str(rec["team"]),
                         "directory_snapshot": f"LDAP/{snap}",
                         "window_start": lo.date().isoformat(), "window_end": hi.date().isoformat()})
        for day in pd.date_range(lo, hi, freq="D"):
            key = (u, day)
            l_d, d_d, h_d = lg.get(key, empty_l), dv.get(key, empty_d), ht.get(key, empty_h)
            feats = compute_features_for_day(l_d, d_d, h_d, day)
            iso = day.date().isoformat()
            e = em.get((u, iso))
            f = fe.get((u, iso))
            h_hours = after_hours(h_d["ts"]) if len(h_d) else pd.Series(dtype=bool)
            urls = h_d["url"].fillna("").str.lower() if len(h_d) else pd.Series(dtype=str)
            kw = urls.str.contains("|".join(JOB_SITE_KEYWORDS + LEAK_SITE_KEYWORDS + CLOUD_STORAGE_KEYWORDS)) \
                if len(h_d) else pd.Series(dtype=bool)
            refs = {
                "source": "cert_r4.2 raw logs (ids are the original CERT event ids)",
                "cap_per_stream": REF_CAP,
                "logon": {"n": int(len(l_d)), "ids": l_d["id"].tolist()[:REF_CAP]},
                "device": {"n": int(len(d_d)), "ids": d_d["id"].tolist()[:REF_CAP]},
                "http": {"n": int(len(h_d)),
                         "ids_after_hours": h_d.loc[h_hours.values, "id"].tolist()[:REF_CAP] if len(h_d) else [],
                         "ids_category_keyword_match": h_d.loc[kw.values, "id"].tolist()[:REF_CAP] if len(h_d) else []},
                "email": {"n": 0 if e is None else e["emails_sent"],
                          "ids_external": [] if e is None else e["_ids_external"]},
                "file": {"n": 0 if f is None else f["removable_media_file_copies"],
                         "ids": [] if f is None else f["_ids"]},
            }
            e_clean = dict(EMPTY_EMAIL) if e is None else {k: v for k, v in e.items() if not k.startswith("_")}
            f_clean = dict(EMPTY_FILE) if f is None else {k: v for k, v in f.items() if not k.startswith("_")}
            n_events = len(l_d) + len(d_d) + len(h_d) + e_clean["emails_sent"] + f_clean["removable_media_file_copies"]
            rows.append({"user": u, "activity_date": iso, **feats,
                         "email_evidence": json.dumps(e_clean), "file_evidence": json.dumps(f_clean),
                         "supporting_event_refs": json.dumps(refs),
                         "activity_present": bool(n_events > 0), "n_source_events": int(n_events)})
    return emp_rows, rows


def main():
    t_all = time.time()
    print(f"RSS at start: {rss_mb():.0f} MB")
    windows, truth, pool_size = select_employees()
    users = sorted(windows)
    print(f"Selected {len(users)} employees (normal pool size {pool_size}): {users}")
    logon, device, files, email, http, stats = scan_raw(users, windows)
    emp_rows, rows = build_daily_records(users, windows, logon, device, files, email, http)

    OUT.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(emp_rows).to_parquet(OUT / "employees.parquet", index=False)
    daily = pd.DataFrame(rows)
    daily.to_parquet(OUT / "daily_records.parquet", index=False)
    truth.to_parquet(OUT / "ground_truth_eval_only.parquet", index=False)

    manifest = {
        "employees": users, "insiders": INSIDERS, "normal_users": [u for u in users if u not in INSIDERS],
        "windows": {u: [w[0].date().isoformat(), w[1].date().isoformat()] for u, w in windows.items()},
        "n_user_days": len(daily), "n_active_user_days": int(daily.activity_present.sum()),
        "n_ground_truth_suspicious_days": int(len(truth)),
        "scan_stats": stats, "elapsed_sec": round(time.time() - t_all, 1), "final_rss_mb": round(rss_mb(), 1),
        "notes": [
            "Raw logs read with column selection; http.csv streamed via pyarrow (content column never converted).",
            "No email bodies, file contents, URLs, file names or e-mail addresses are retained in outputs.",
            "Ground truth is kept in ground_truth_eval_only.parquet and never joined into feature records.",
        ],
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("n_user_days", "n_active_user_days", "n_ground_truth_suspicious_days",
                                                "elapsed_sec", "final_rss_mb")}, indent=2))


if __name__ == "__main__":
    main()
