"""
Phase 6, Task 2: build the expanded OFFLINE evaluation population for the
adaptive risk scoring engine.

Population and partitions
-------------------------
The HF dataset splits CERT r4.2 users disjointly (706 train / 146
validation / 148 test). XGBoost was trained on the train users, so its
scores for them are in-sample and optimistic. Partitions therefore follow
the HF split, which keeps them user-disjoint:

  tuning     HF-validation users: all insiders + all non-insider users
  heldout    HF-test users:       all insiders + all non-insider users
  in_sample  HF-train users:      all insiders + a seeded sample of
             non-insiders, padding normals to ~300. Reported separately,
             never used for tuning or for headline claims.

Windows (calendar days, clamped to the data range 2010-01-02..2011-05-17)
  insider : [first incident day - 60, last incident day + 14]
  normal  : the window of a randomly chosen insider of the same partition
            (seeded), so normal and insider days cover the same periods.

Stage "extract": raw logs -> daily records (the same validated feature
  code as the UEBA subset; http.csv is streamed once).
Stage "signals": daily records -> per user-day signals used by the risk
  engine (XGBoost + Isolation Forest scores in batch, UEBA deviations
  against strictly earlier history). No model is retrained; the XGBoost
  threshold is unchanged.

Ground truth goes to ground_truth_eval_only.parquet and is never joined
into the records or signals. Nothing here is uploaded to Supabase.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import psutil  # noqa: E402

from common import DATA_PROCESSED, RANDOM_SEED  # noqa: E402

OUT = DATA_PROCESSED / "risk_eval"
DATA_START, DATA_END = pd.Timestamp("2010-01-02"), pd.Timestamp("2011-05-17")
LEAD_DAYS, TAIL_DAYS = 60, 14
N_NORMAL_TARGET = 300
PARTITION_OF_SPLIT = {"validation": "tuning", "test": "heldout", "train": "in_sample"}
STREAMS = ("logon", "device", "http", "email", "file")
proc = psutil.Process()


def rss_mb():
    return proc.memory_info().rss / 2**20


# ---------------------------------------------------------------------------
def select_population():
    gt = pd.read_parquet(DATA_PROCESSED / "evidence" / "ground_truth_mapping.parquet")
    hf_split = {}
    for s in ("train", "validation", "test"):
        for u in pd.read_parquet(DATA_PROCESSED / f"{s}.parquet", columns=["user"]).user.unique():
            hf_split[u] = s
    raw_users = set(pd.read_csv(ROOT / "datasets" / "r4.2" / "logon.csv", usecols=["user"])["user"].unique())
    any_insider = set(pd.read_csv(ROOT / "datasets" / "answers" / "insiders.csv")["user"])

    windows, truth, part = {}, [], {}
    ins_windows = {p: [] for p in PARTITION_OF_SPLIT.values()}
    for _, r in gt.iterrows():
        days = sorted(pd.to_datetime(r.suspicious_user_days))
        lo = max(DATA_START, days[0] - pd.Timedelta(days=LEAD_DAYS))
        hi = min(DATA_END, days[-1] + pd.Timedelta(days=TAIL_DAYS))
        windows[r.user] = (lo, hi)
        p = PARTITION_OF_SPLIT[hf_split[r.user]]
        part[r.user] = p
        ins_windows[p].append((lo, hi))
        truth += [{"user": r.user, "date": d.date().isoformat(), "label": 1, "scenario": int(r.insiders_csv_scenario),
                   "incident_start": str(r.incident_start)[:10], "incident_end": str(r.incident_end)[:10]}
                  for d in days]

    rng = np.random.default_rng(RANDOM_SEED)
    pools = {p: sorted(u for u in raw_users if u not in any_insider and PARTITION_OF_SPLIT[hf_split[u]] == p)
             for p in PARTITION_OF_SPLIT.values()}
    chosen = {"tuning": pools["tuning"], "heldout": pools["heldout"]}
    n_pad = max(0, N_NORMAL_TARGET - len(chosen["tuning"]) - len(chosen["heldout"]))
    chosen["in_sample"] = sorted(rng.choice(pools["in_sample"], size=n_pad, replace=False).tolist())
    for p, users in chosen.items():
        for u in users:
            lo, hi = ins_windows[p][int(rng.integers(len(ins_windows[p])))]
            windows[u] = (lo, hi)
            part[u] = p
    pop = pd.DataFrame({"source_user_id": sorted(windows)})
    pop["partition"] = pop.source_user_id.map(part)
    pop["hf_split"] = pop.source_user_id.map(hf_split)
    pop["window_start"] = pop.source_user_id.map(lambda u: windows[u][0].date().isoformat())
    pop["window_end"] = pop.source_user_id.map(lambda u: windows[u][1].date().isoformat())
    info = {"normal_pool_sizes": {p: len(v) for p, v in pools.items()},
            "n_normal_selected": {p: len(v) for p, v in chosen.items()}}
    return windows, pop, pd.DataFrame(truth), info


def stage_extract():
    from prepare_ueba_subset import build_daily_records, scan_raw
    t0 = time.time()
    windows, pop, truth, info = select_population()
    users = sorted(windows)
    print(f"population: {len(users)} users; {info}")
    logon, device, files, email, http, stats = scan_raw(users, windows)
    peak_scan = rss_mb()
    emp_rows, rows = build_daily_records(users, windows, logon, device, files, email, http)
    del logon, device, files, email, http
    OUT.mkdir(parents=True, exist_ok=True)
    emp = pd.DataFrame(emp_rows).merge(pop, on=["source_user_id", "window_start", "window_end"])
    emp.to_parquet(OUT / "employees.parquet", index=False)
    daily = pd.DataFrame(rows)
    daily.to_parquet(OUT / "daily_records.parquet", index=False)
    truth.to_parquet(OUT / "ground_truth_eval_only.parquet", index=False)
    gt_users = set(truth.user)
    manifest = {
        "stage": "extract", "n_users": len(users),
        "by_partition": {p: {"users": int((pop.partition == p).sum()),
                             "insiders": int(pop[pop.partition == p].source_user_id.isin(gt_users).sum())}
                         for p in ("tuning", "heldout", "in_sample")},
        "selection": info, "n_user_days": len(daily), "n_active_user_days": int(daily.activity_present.sum()),
        "n_ground_truth_suspicious_days": int(len(truth)), "lead_days": LEAD_DAYS, "tail_days": TAIL_DAYS,
        "scan_stats": stats, "peak_rss_mb_after_scan": round(peak_scan, 1),
        "elapsed_sec": round(time.time() - t0, 1), "final_rss_mb": round(rss_mb(), 1),
        "notes": ["Ground truth only in ground_truth_eval_only.parquet; never joined into records or signals.",
                  "Not uploaded to Supabase.",
                  "Normal users of each partition reuse randomly chosen insider windows of the same partition."],
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("n_users", "by_partition", "n_user_days", "n_active_user_days",
                                                "n_ground_truth_suspicious_days", "elapsed_sec",
                                                "peak_rss_mb_after_scan")}, indent=2))


# ---------------------------------------------------------------------------
def to_record(r: dict) -> dict:
    """Daily parquet row -> the dict shape the services expect (all streams
    observed: extracted from complete raw logs)."""
    from backend.core.config import FEATURE_EXTRACTION_VERSION
    from backend.database.repositories import FEATURE_COLUMNS
    row = {"source_user_id": r["user"], "activity_date": r["activity_date"]}
    for c in FEATURE_COLUMNS:
        row[c] = int(r[c])
    row["email_evidence"] = json.loads(r["email_evidence"])
    row["file_evidence"] = json.loads(r["file_evidence"])
    row["data_completeness"] = {s: True for s in STREAMS}
    row["completeness_status"] = "complete"
    row["activity_present"] = bool(r["activity_present"])
    row["feature_extraction_version"] = FEATURE_EXTRACTION_VERSION
    return row


UEBA_KEEP = ("metric", "status", "current_value", "z_score", "direction", "band", "notable", "method",
             "empirical_exceedance", "delta_vs_median")


def _ueba_for_user(args):
    user, recs = args
    from backend.services.statistical_memory import StatisticalMemory
    from backend.services.ueba_service import UebaService
    mem, ueba = StatisticalMemory(), UebaService()
    out = []
    for i, r in enumerate(recs):
        if not r["activity_present"]:
            continue
        hist = recs[max(0, i - 90):i]           # strictly earlier days only
        b = mem.compute_all(hist, r["activity_date"])
        ev = ueba.evaluate(r, b)
        out.append({"user": user, "activity_date": r["activity_date"], "n_prior_days": i,
                    "ueba": json.dumps({"summary": ev["summary"],
                                        "metrics": [{k: m.get(k) for k in UEBA_KEEP} for m in ev["metrics"]]})})
    return out


def stage_signals(workers: int):
    t0 = time.time()
    daily = pd.read_parquet(OUT / "daily_records.parquet").sort_values(["user", "activity_date"])
    recs_by_user = {u: [to_record(r) for r in g.to_dict("records")] for u, g in daily.groupby("user", sort=True)}

    # UEBA (pure Python) in a process pool, BEFORE any xgboost import in this process.
    with Pool(workers) as pool:
        parts = pool.map(_ueba_for_user, list(recs_by_user.items()), chunksize=4)
    ueba = pd.DataFrame([x for p in parts for x in p])
    t_ueba = time.time() - t0

    import torch  # noqa: F401  (OpenMP order: torch before xgboost, as elsewhere in the project)
    from backend.database.repositories import FEATURE_COLUMNS
    from inference import TabularInferenceEngine
    eng = TabularInferenceEngine()
    act = daily[daily.activity_present].copy()
    X = act[FEATURE_COLUMNS].to_numpy(dtype=np.float64)
    act["xgboost_score"] = eng.xgboost_model.predict_proba(X)[:, 1]
    act["xgboost_threshold"] = eng._thresholds["xgboost"]
    act["xgboost_classification"] = np.where(act.xgboost_score >= eng._thresholds["xgboost"], "suspicious", "normal")
    act["isolation_forest_score"] = -eng.isolation_forest.score_samples(X)
    act["logon_present"] = act.logon_count > 0
    keep = ["user", "activity_date", *FEATURE_COLUMNS, "email_evidence", "file_evidence", "xgboost_score",
            "xgboost_threshold", "xgboost_classification", "isolation_forest_score"]
    sig = act[keep].merge(ueba, on=["user", "activity_date"], how="left", validate="one_to_one")
    sig.to_parquet(OUT / "signals.parquet", index=False)
    man = json.loads((OUT / "manifest.json").read_text(encoding="utf-8"))
    man["signals"] = {"n_rows": len(sig), "ueba_sec": round(t_ueba, 1), "total_sec": round(time.time() - t0, 1),
                      "workers": workers, "rss_mb_main": round(rss_mb(), 1),
                      "xgboost_threshold": float(eng._thresholds["xgboost"]),
                      "note": "Scores from the existing, unmodified models; UEBA uses only strictly earlier days."}
    (OUT / "manifest.json").write_text(json.dumps(man, indent=2), encoding="utf-8")
    print(json.dumps(man["signals"], indent=2))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["extract", "signals", "all"], default="all")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    if a.stage in ("extract", "all"):
        stage_extract()
    if a.stage in ("signals", "all"):
        stage_signals(a.workers)
