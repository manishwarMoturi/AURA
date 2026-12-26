"""
Seed AURA's persistent memory from the bounded CERT r4.2 subset
(data/processed/ueba_subset, built by prepare_ueba_subset.py).

Steps: employees -> daily_activity_features -> behavioral_baselines (bulk,
leakage-safe) -> behavioral_memory (MiniLM) -> optional integrated analysis
(detection_results, review-queue alerts).

Backend:
  --backend supabase : the real Supabase project from .env (requires the
                       migrations in backend/database/migrations applied)
  --backend local    : in-process LocalRepository (same keys/constraints),
                       snapshot written to data/processed/local_db/
  --backend auto     : Supabase if its schema is ready, otherwise local

Only aggregates, capped event-id references, baselines, summaries and
embeddings are written; raw CERT logs never are. Ground truth is not
written to the database.
"""

from __future__ import annotations

import argparse
import json
from datetime import date, timedelta
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8")

import pandas as pd  # noqa: E402
import psutil  # noqa: E402

from backend.core.config import (  # noqa: E402
    BASELINE_VERSION, FEATURE_EXTRACTION_VERSION, LOCAL_DB_DIR, SOURCE_DATASET_R42, UEBA_SUBSET_DIR, load_settings,
)
from backend.database.client import DatabaseError  # noqa: E402
from backend.database.repositories import FEATURE_COLUMNS, AuraRepository, LocalRepository, get_repository  # noqa: E402
from backend.services.statistical_memory import StatisticalMemory, to_baseline_row  # noqa: E402

STREAMS = ("logon", "device", "http", "email", "file")
SNAPSHOT = LOCAL_DB_DIR / "aura_local_db.json"


def rss_mb() -> float:
    return psutil.Process().memory_info().rss / 2**20


def load_subset():
    emp = pd.read_parquet(UEBA_SUBSET_DIR / "employees.parquet")
    daily = pd.read_parquet(UEBA_SUBSET_DIR / "daily_records.parquet")
    return emp, daily


def employee_rows(emp: pd.DataFrame) -> list[dict]:
    return [{"source_dataset": SOURCE_DATASET_R42, "source_user_id": r.source_user_id, "role": r.role,
             "department": r.department, "business_unit": r.business_unit, "functional_unit": r.functional_unit,
             "team": r.team, "directory_snapshot": r.directory_snapshot} for r in emp.itertuples()]


def daily_rows(daily: pd.DataFrame, user_to_id: dict, missing_streams: dict | None = None) -> list[dict]:
    """missing_streams: optional {(user, date): [streams]} to simulate non-ingested streams (tests only)."""
    out = []
    for r in daily.to_dict("records"):
        comp = {s: True for s in STREAMS}
        miss = (missing_streams or {}).get((r["user"], r["activity_date"]), [])
        for s in miss:
            comp[s] = False
        row = {"employee_id": user_to_id[r["user"]], "activity_date": r["activity_date"]}
        for c in FEATURE_COLUMNS:
            row[c] = int(r[c])
        if "logon" in miss:
            for c in ("logon_count", "logoff_count", "after_hours_logon", "weekend_logon"):
                row[c] = None
        if "device" in miss:
            for c in ("usb_connect", "usb_disconnect", "usb_connect_after_hours"):
                row[c] = None
        if "http" in miss:
            for c in ("http_visits", "http_after_hours", "http_job_sites", "http_leak_sites", "http_cloud_storage"):
                row[c] = None
        if miss and any(s in miss for s in ("logon", "device", "http")):
            row["distinct_pcs"] = None
        row["email_evidence"] = None if "email" in miss else json.loads(r["email_evidence"])
        row["file_evidence"] = None if "file" in miss else json.loads(r["file_evidence"])
        row["data_completeness"] = comp
        row["completeness_status"] = "complete" if not miss else ("missing" if len(miss) == len(STREAMS) else "partial")
        row["activity_present"] = bool(r["activity_present"])
        row["feature_extraction_version"] = FEATURE_EXTRACTION_VERSION
        row["supporting_event_refs"] = json.loads(r["supporting_event_refs"])
        out.append(row)
    return out


def seed(repo: AuraRepository, *, with_embeddings: bool = True, analyze: str = "none",
         missing_streams: dict | None = None, log=print) -> dict:
    timings, t_all = {}, time.time()
    emp, daily = load_subset()

    t = time.time()
    stored = repo.upsert_employees(employee_rows(emp))
    user_to_id = {e["source_user_id"]: e["id"] for e in stored}
    if len(user_to_id) != len(emp):  # Supabase may return partial representation on conflict
        user_to_id = {u: repo.get_employee(SOURCE_DATASET_R42, u)["id"] for u in emp.source_user_id}
    timings["employees"] = time.time() - t
    log(f"employees upserted: {len(user_to_id)}")

    t = time.time()
    drows = daily_rows(daily, user_to_id, missing_streams)
    repo.upsert_daily_features(drows)
    timings["daily_features"] = time.time() - t
    log(f"daily_activity_features upserted: {len(drows)}")

    t = time.time()
    mem = StatisticalMemory()
    by_emp: dict[str, list] = {}
    for r in drows:
        by_emp.setdefault(r["employee_id"], []).append(r)
    brows = []
    for eid, hist in by_emp.items():
        for r in hist:
            for b in mem.compute_all(hist, r["activity_date"]).values():
                brows.append(to_baseline_row(eid, b, BASELINE_VERSION, FEATURE_EXTRACTION_VERSION))
    repo.upsert_baselines(brows)
    timings["baselines"] = time.time() - t
    log(f"behavioral_baselines upserted: {len(brows)} "
        f"({sum(b['status'] == 'ok' for b in brows)} ok, {sum(b['status'] != 'ok' for b in brows)} insufficient_history)")

    n_mem = 0
    if with_embeddings:
        from backend.services.semantic_memory import SemanticMemory
        t = time.time()
        sem = SemanticMemory(repo)
        n_mem = sem.store(drows)
        timings["embeddings"] = time.time() - t
        timings["minilm_load"] = SemanticMemory.load_seconds
        log(f"behavioral_memory upserted: {n_mem} (MiniLM load {SemanticMemory.load_seconds:.2f}s)")

    n_analyzed, n_suspicious, n_alerts = 0, 0, 0
    if analyze != "none":
        from backend.services.behavioral_analysis import BehavioralAnalysisService
        t = time.time()
        svc = BehavioralAnalysisService(repo)
        targets = [r for r in drows if analyze == "all" or r["activity_present"]]
        for r in targets:
            # Historical replay: an alert for day D is stamped as raised the next
            # morning, so it (and any feedback) can never predate its activity.
            nxt = (date.fromisoformat(str(r["activity_date"])[:10]) + timedelta(days=1)).isoformat()
            res = svc.analyze(r["employee_id"], r["activity_date"], persist=True, create_alert=True,
                              persist_baselines=False, alert_created_at=f"{nxt}T09:00:00+00:00")
            n_analyzed += 1
            n_suspicious += res["classification"] == "suspicious"
            n_alerts += bool(res.get("alert_created"))
        timings["analysis"] = time.time() - t
        log(f"analyzed {n_analyzed} employee-days: {n_suspicious} XGBoost-suspicious, {n_alerts} review alerts")

    return {"n_employees": len(user_to_id), "n_daily_rows": len(drows), "n_baseline_rows": len(brows),
            "n_baseline_ok": sum(b["status"] == "ok" for b in brows), "n_memories": n_mem,
            "n_analyzed": n_analyzed, "n_xgb_suspicious": n_suspicious, "n_alerts": n_alerts,
            "timings_sec": {k: round(v, 2) for k, v in timings.items() if v is not None},
            "total_sec": round(time.time() - t_all, 2), "rss_mb": round(rss_mb(), 1),
            "user_to_id": user_to_id}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["auto", "supabase", "local"], default="auto")
    ap.add_argument("--analyze", choices=["none", "active", "all"], default="active")
    ap.add_argument("--no-embeddings", action="store_true")
    ap.add_argument("--repeat", type=int, default=1,
                    help="run the ingestion N times to verify idempotency (row counts are recorded after each run)")
    args = ap.parse_args()

    settings = load_settings()
    print("settings:", settings.describe())
    backend = args.backend
    if backend in ("auto", "supabase"):
        try:
            repo = get_repository("supabase", settings)
            status = repo.verify_connection()
            print("supabase connection:", {k: status[k] for k in ("authenticated", "schema_ready", "latency_sec")},
                  "missing tables:", [t for t, v in status["tables"].items() if v != "ok"])
            if not status["schema_ready"]:
                if backend == "supabase":
                    print("BLOCKER: Supabase schema not applied. Run 001/002/003 migrations in the SQL editor.")
                    return 2
                print("Supabase schema not ready -> falling back to the local repository.")
                backend = "local"
            else:
                backend = "supabase"
        except DatabaseError as exc:
            if backend == "supabase":
                print("BLOCKER:", exc)
                return 2
            print("Supabase unavailable -> local repository:", exc)
            backend = "local"
    if backend == "local":
        repo = LocalRepository()

    counts_before = repo.table_counts()
    runs = []
    for i in range(max(1, args.repeat)):
        result = seed(repo, with_embeddings=not args.no_embeddings, analyze=args.analyze)
        runs.append({"run": i + 1, "table_counts": repo.table_counts(), "n_new_alerts": result["n_alerts"],
                     "total_sec": result["total_sec"]})
    result["backend"] = repo.backend_name
    result["table_counts_before"] = counts_before
    result["runs"] = runs
    result["table_counts"] = repo.table_counts()
    result["storage"] = repo.storage_usage()
    if isinstance(repo, LocalRepository):
        repo.save_snapshot(SNAPSHOT)
        result["snapshot"] = str(SNAPSHOT.relative_to(SNAPSHOT.parents[3]))
    summary = {k: v for k, v in result.items() if k != "user_to_id"}
    print(json.dumps(summary, indent=2, default=str))
    out = Path(__file__).resolve().parent.parent / "reports" / f"seed_summary_{repo.backend_name}.json"
    out.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
