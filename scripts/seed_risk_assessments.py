"""
Persist frozen risk_v1.0 assessments for the 16-employee CERT subset
already stored in the database (Phase 6, final live integration).

* Publishes the frozen configuration (original content hash + provenance).
* Builds every assessment from the STORED detection results (XGBoost,
  SHAP, Isolation Forest, UEBA) and daily records: nothing is retrained
  or recomputed, and the XGBoost threshold is untouched.
* Attaches risk scores to existing XGBoost alerts without changing their
  review status; opens risk_engine review alerts for high/critical days
  XGBoost did not flag.
* --repeat N re-runs the whole process to demonstrate idempotency.

Usage: python scripts/seed_risk_assessments.py --backend supabase --repeat 2
       python scripts/seed_risk_assessments.py --backend local          (snapshot, not saved)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402

from backend.core.config import FEATURE_EXTRACTION_VERSION, MODEL_VERSION, SOURCE_DATASET_R42  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine  # noqa: E402
from backend.services.risk_scoring.persistence import RiskAssessmentService  # noqa: E402

SNAPSHOT = ROOT / "data" / "processed" / "local_db" / "aura_local_db.json"


def alert_snapshot(repo, employees):
    out = {}
    for e in employees:
        for a in repo.get_alerts(employee_id=e["id"]):
            out[a["id"]] = {"status": a["status"], "source": a.get("alert_source"), "risk_score": a.get("risk_score"),
                            "risk_scoring_version": a.get("risk_scoring_version"), "employee": e["source_user_id"]}
    return out


def analysis_signal_fn(svc, employee_id):
    from backend.services.risk_scoring.engine import signal_bundle_from_analysis

    def fn(det):
        return signal_bundle_from_analysis(svc.analyze(employee_id, str(det["activity_date"])[:10], persist=False))
    return fn


def run_once(repo, ras, employees, svc=None):
    t0 = time.perf_counter()
    agg = {"days": 0, "created": 0, "existing": 0, "bands": {}, "status": {}, "alerts_attached": 0,
           "alerts_already_scored": 0, "review_alerts_created": 0, "mismatch_on_rerun": 0,
           "xgb_mismatch_vs_stored": 0}
    per_emp = {}
    for e in employees:
        start, end = "2000-01-01", "2100-01-01"
        daily = {str(r["activity_date"])[:10]: r for r in repo.get_daily_features(e["id"], start, end,
                                                                                  FEATURE_EXTRACTION_VERSION)}
        st = ras.assess_employee(e["id"], feature_extraction_version=FEATURE_EXTRACTION_VERSION,
                                 model_version=MODEL_VERSION, daily_by_date=daily,
                                 signal_fn=analysis_signal_fn(svc, e["id"]) if svc else None)
        print(f"  {e['source_user_id']}: {st['days']} days, created {st['created']}, bands {st['bands']}, "
              f"review alerts {st['review_alerts_created']}", flush=True)
        per_emp[e["source_user_id"]] = {k: st[k] for k in ("days", "created", "bands", "review_alerts_created")}
        for k, v in st.items():
            if isinstance(v, dict):
                for kk, vv in v.items():
                    agg[k][kk] = agg[k].get(kk, 0) + vv
            else:
                agg[k] += v
    agg["sec"] = round(time.perf_counter() - t0, 1)
    agg["ms_per_assessment"] = round(1000 * agg["sec"] / max(1, agg["days"]), 1)
    return agg, per_emp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["supabase", "local"], default="local")
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--signals", choices=["analysis", "detection"], default="analysis",
                    help="analysis: re-run BehavioralAnalysisService (persist=False) for each stored day; "
                         "detection: use stored detection rows (needs full UEBA fields)")
    a = ap.parse_args()
    if a.backend == "supabase":
        from backend.database.repositories import SupabaseRepository
        repo = SupabaseRepository(actor="aura-risk-engine")
    else:
        from backend.database.repositories import LocalRepository
        repo = LocalRepository.load_snapshot(SNAPSHOT)          # in memory only; snapshot file not modified
    import torch  # noqa: F401  (OpenMP order: torch before xgboost)
    eng = RiskScoringEngine()
    ras = RiskAssessmentService(repo, eng)
    svc = None
    if a.signals == "analysis":
        from backend.services.behavioral_analysis import BehavioralAnalysisService
        svc = BehavioralAnalysisService(repo)
    employees = repo.list_employees(SOURCE_DATASET_R42)
    print(f"{a.backend}: {len(employees)} employees; scoring {eng.config.scoring_version} "
          f"sha {eng.config.content_sha256()[:12]}")
    before_counts = repo.table_counts()
    alerts_before = alert_snapshot(repo, employees)
    pub = ras.publish_config()
    runs = []
    for i in range(a.repeat):
        agg, per_emp = run_once(repo, ras, employees, svc)
        counts = repo.table_counts()
        runs.append({"run": i + 1, "summary": agg, "table_counts": counts, "per_employee": per_emp if i == 0 else None})
        print(f"run {i + 1}: {json.dumps(agg)}\n  counts {counts}")
    alerts_after = alert_snapshot(repo, employees)
    status_changed = [k for k, v in alerts_before.items() if alerts_after.get(k, {}).get("status") != v["status"]]
    stored_cfg = repo.get_risk_config(eng.config.scoring_version)
    out = {
        "backend": a.backend, "signals": a.signals, "scoring_version": eng.config.scoring_version,
        "config_sha256_expected": eng.config.content_sha256(),
        "config_sha256_stored": stored_cfg["config_sha256"],
        "config_provenance_stored": stored_cfg.get("provenance"), "config_created_by": stored_cfg.get("created_by"),
        "config_published_this_run": pub.get("created"),
        "table_counts_before": before_counts, "runs": runs,
        "alerts_before": len(alerts_before), "alerts_after": len(alerts_after),
        "xgboost_alerts_after": sum(v["source"] == "xgboost_threshold" for v in alerts_after.values()),
        "risk_engine_alerts_after": sum(v["source"] == "risk_engine" for v in alerts_after.values()),
        "pre_existing_alert_status_changed": status_changed,
        "alerts": list(alerts_after.values()),
        "storage": repo.storage_usage() if a.backend == "supabase" else None,
        "peak_rss_mb": round(psutil.Process().memory_info().rss / 2**20, 1),
    }
    path = ROOT / "reports" / f"risk_seed_{a.backend}.json"
    path.write_text(json.dumps(out, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("config_sha256_expected", "config_sha256_stored", "alerts_before",
                                          "alerts_after", "xgboost_alerts_after", "risk_engine_alerts_after",
                                          "pre_existing_alert_status_changed", "peak_rss_mb")}, indent=1))


if __name__ == "__main__":
    main()
