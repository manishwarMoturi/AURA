"""
Live Supabase latency benchmark (read-only except where noted).

Measures, against the seeded cert_r4.2 subset:
  * individual repository operations (PostgREST round trips, RPCs)
  * pgvector retrieval through match_behavioral_memory (same_employee /
    historical_patterns)
  * integrated behavioral analysis (persist=False: no rows are written)
  * Postgres storage via aura_storage_usage()

Writes reports/benchmark_supabase.json. Never prints credentials.
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402

from backend.core.config import (  # noqa: E402
    EMBEDDING_MODEL_VERSION, FEATURE_EXTRACTION_VERSION, REPORTS_DIR, SOURCE_DATASET_R42, SUMMARY_TEMPLATE_VERSION,
)
from backend.database.repositories import SupabaseRepository  # noqa: E402
from backend.services.behavioral_analysis import BehavioralAnalysisService  # noqa: E402  (torch before xgboost)
from backend.services.semantic_memory import SemanticMemory, build_summary  # noqa: E402


def timed(fn, n):
    out = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t0) * 1000)
    return out


def summ(ms):
    ms = sorted(ms)
    return {"n": len(ms), "median_ms": round(statistics.median(ms), 1),
            "p90_ms": round(ms[int(0.9 * (len(ms) - 1))], 1), "min_ms": round(ms[0], 1), "max_ms": round(ms[-1], 1)}


def main():
    proc = psutil.Process()
    repo = SupabaseRepository(actor="aura-benchmark")
    emps = repo.list_employees(SOURCE_DATASET_R42)
    e = next(x for x in emps if x["source_user_id"] == "BDV0168")
    rows = repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)
    day = rows[45]["activity_date"]
    sem = SemanticMemory(repo)
    q = sem.embed([build_summary(rows[45])])[0].tolist()
    vers = dict(embedding_model_version=EMBEDDING_MODEL_VERSION, summary_template_version=SUMMARY_TEMPLATE_VERSION,
                feature_extraction_version=FEATURE_EXTRACTION_VERSION)
    N = 15
    ops = {
        "get_employee (PostgREST select)": lambda: repo.get_employee(SOURCE_DATASET_R42, "BDV0168"),
        "get_daily_features 90-day history": lambda: repo.get_daily_features(e["id"], "2010-01-01", day,
                                                                              FEATURE_EXTRACTION_VERSION),
        "get_baselines (7 rows)": lambda: repo.get_baselines(e["id"], day, "stat_baseline_v1.0", FEATURE_EXTRACTION_VERSION),
        "match_behavioral_memory same_employee k=5": lambda: repo.match_memories(
            q, source_dataset=SOURCE_DATASET_R42, before_date=day, scope="same_employee", employee_id=e["id"], k=5, **vers),
        "match_behavioral_memory historical_patterns k=10": lambda: repo.match_memories(
            q, source_dataset=SOURCE_DATASET_R42, before_date=day, scope="historical_patterns", k=10, **vers),
        "get_alerts (open)": lambda: repo.get_alerts(status="open"),
        "aura_storage_usage() RPC": lambda: repo.storage_usage(),
    }
    out = {"note": "Network round trips from this machine to the Supabase project; includes TLS/HTTP overhead.",
           "operations": {}}
    for name, fn in ops.items():
        fn()  # warm-up
        out["operations"][name] = summ(timed(fn, N))
        print(name, out["operations"][name])

    # integrated analysis, nothing persisted
    svc = BehavioralAnalysisService(repo)
    targets = [(x["id"], r["activity_date"]) for x in emps[:10]
               for r in repo.get_daily_features(x["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)[40:42]]
    svc.analyze(*targets[0], persist=False)
    totals, parts = [], {"model": [], "baselines_and_ueba": [], "semantic_retrieval": []}
    for eid, d in targets:
        t0 = time.perf_counter()
        res = svc.analyze(eid, d, persist=False)
        totals.append((time.perf_counter() - t0) * 1000)
        for k in parts:
            parts[k].append(res["timing_sec"][k] * 1000)
    out["integrated_analysis_persist_false"] = {"total": summ(totals), **{k: summ(v) for k, v in parts.items()}}
    print("integrated analysis", out["integrated_analysis_persist_false"]["total"])

    st = repo.storage_usage()
    out["storage"] = st
    out["table_counts"] = repo.table_counts()
    out["rss_mb"] = round(proc.memory_info().rss / 1e6, 1)
    (REPORTS_DIR / "benchmark_supabase.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    print("storage total bytes:", st["total_bytes"])


if __name__ == "__main__":
    main()
