"""Phase 7a: persist the four deterministic agent findings + one consensus row for each of the
671 live risk_v1.0 assessments (migration 005), twice, to verify idempotency.

Approach (minimal recomputation and network round trips):
  * the agents run locally on the in-memory snapshot (analysis cached once per day);
  * live employees and live assessments are read once per employee (READ ONLY);
  * each local day is matched to its live assessment by (CERT user, date) and must agree on
    feature-extraction / model / scoring versions and on daily score, accumulated score, band
    and status -- otherwise the run aborts before writing anything;
  * rows reference only LIVE ids; inserts are bounded batches of INSERT .. ON CONFLICT DO NOTHING;
  * narratives are NOT generated here (no router): template text is reconstructible and
    FakeProvider output is never stored as real provider output; no llm_invocations rows;
  * live assessments, alerts and review statuses are fingerprinted before and after.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402
import torch  # noqa: E402,F401  (OpenMP order: torch before xgboost)

from backend.core.config import DATA_PROCESSED, FEATURE_EXTRACTION_VERSION, MODEL_VERSION, REPORTS_DIR, SOURCE_DATASET_R42  # noqa: E402
from backend.database.repositories import LocalRepository, SupabaseRepository  # noqa: E402
from backend.services.agents.context_loader import AgentContextLoader  # noqa: E402
from backend.services.agents.contracts import AGENT_SCHEMA_VERSION, AGENT_VERSION, CONSENSUS_VERSION  # noqa: E402
from backend.services.agents.orchestrator import AgentOrchestrator  # noqa: E402
from backend.services.behavioral_analysis import BehavioralAnalysisService  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine, signal_bundle_from_analysis  # noqa: E402
from backend.services.risk_scoring.persistence import RiskAssessmentService  # noqa: E402

SNAPSHOT = DATA_PROCESSED / "local_db" / "aura_local_db.json"
SCORE_KEYS = ("daily_score", "accumulated_score", "risk_band", "assessment_status")


def _d(x):
    return str(x)[:10]


def _f(v):
    return None if v is None else round(float(v), 4)


def fingerprint(rows, keys):
    blob = json.dumps(sorted([[str(r.get(k)) for k in keys] for r in rows]))
    return hashlib.sha256(blob.encode()).hexdigest()


def live_state(live, emps):
    ra, al = [], []
    for e in emps.values():
        ra += live.get_risk_assessments(e["id"], scoring_version="risk_v1.0")
        al += live.get_alerts(employee_id=e["id"])
    return {"n_assessments": len(ra), "n_alerts": len(al),
            "assessments_fp": fingerprint(ra, ("id",) + SCORE_KEYS),
            "alerts_fp": fingerprint(al, ("id", "status", "risk_score", "risk_assessment_id", "alert_source")),
            "alert_statuses": {s: sum(a["status"] == s for a in al) for s in sorted({a["status"] for a in al})}}


def count_agent_rows(live):
    out = {}
    for name in ("behavior", "device", "communication", "file_access", "consensus"):
        res = live._exec(lambda n=name: live.client.table("agent_results").select("id", count="exact")
                         .eq("agent_name", n).limit(1))
        out[name] = res.count
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true", help="build and verify rows, write nothing")
    args = ap.parse_args()
    proc = psutil.Process()
    t_all = time.perf_counter()
    report = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "versions": {
        "agent": AGENT_VERSION, "schema": AGENT_SCHEMA_VERSION, "consensus": CONSENSUS_VERSION,
        "scoring": "risk_v1.0", "feature_extraction": FEATURE_EXTRACTION_VERSION, "model": MODEL_VERSION},
        "narratives_generated": False, "external_llm_calls": 0}

    # 1. local snapshot, assessments recomputed exactly as the live seeding, analyses cached once per day
    repo = LocalRepository.load_snapshot(SNAPSHOT)
    svc = BehavioralAnalysisService(repo)
    ras = RiskAssessmentService(repo, RiskScoringEngine())
    ras.publish_config()
    local_emps = {e["source_user_id"]: e for e in repo.list_employees(SOURCE_DATASET_R42)}
    cache = {}
    t0 = time.perf_counter()
    for u, e in local_emps.items():
        daily = {_d(r["activity_date"]): r for r in
                 repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)}

        def sig(det, u=u, eid=e["id"]):
            d = _d(det["activity_date"])
            cache[(u, d)] = svc.analyze(eid, d, persist=False)
            return signal_bundle_from_analysis(cache[(u, d)])
        ras.assess_employee(e["id"], feature_extraction_version=FEATURE_EXTRACTION_VERSION, model_version=MODEL_VERSION,
                            daily_by_date=daily, signal_fn=sig)
    report["local_rebuild_sec"] = round(time.perf_counter() - t0, 1)
    local_ra = {(u, _d(r["activity_date"])): r for u, e in local_emps.items()
                for r in repo.get_risk_assessments(e["id"], scoring_version="risk_v1.0")}

    # 2. live identity (read once per employee) and consistency check
    live = SupabaseRepository(actor="aura-agent-engine")
    t0 = time.perf_counter()
    live_emps = {e["source_user_id"]: e for e in live.list_employees(SOURCE_DATASET_R42)}
    live_ra = {}
    for u, e in live_emps.items():
        for r in live.get_risk_assessments(e["id"], scoring_version="risk_v1.0"):
            live_ra[(u, _d(r["activity_date"]))] = r
    report["live_read_sec"] = round(time.perf_counter() - t0, 2)
    problems = []
    if set(local_ra) != set(live_ra):
        problems.append(f"day sets differ: local {len(local_ra)}, live {len(live_ra)}")
    for k, lr in live_ra.items():
        lo = local_ra.get(k)
        if lo is None:
            continue
        if (lr["feature_extraction_version"], lr["model_version"], lr["scoring_version"]) != \
                (FEATURE_EXTRACTION_VERSION, MODEL_VERSION, "risk_v1.0"):
            problems.append(f"{k}: version mismatch")
        if any((_f(lo[s]) != _f(lr[s])) if s in ("daily_score", "accumulated_score") else lo[s] != lr[s]
               for s in SCORE_KEYS):
            problems.append(f"{k}: score mismatch")
        if lr["employee_id"] != live_emps[k[0]]["id"]:
            problems.append(f"{k}: live employee mismatch")
    report["identity_check"] = {"days": len(live_ra), "problems": problems[:20], "n_problems": len(problems)}
    if problems:
        report["aborted"] = "identity/version check failed; nothing written"
        (REPORTS_DIR / "agent_persistence_live.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
        print(json.dumps(report, indent=1))
        raise SystemExit(2)

    before = live_state(live, live_emps)
    counts_before = live.table_counts()
    report["live_before"] = {"state": before, "counts": counts_before}

    # 3. run the agents locally against the LIVE assessment rows (ids, contributions) -- no router
    loader = AgentContextLoader(live)      # band_basis read once from the live config; assessments supplied
    orch = AgentOrchestrator(loader, router=None, persistence=None)
    rows, statuses, completeness = [], {}, {}
    t0 = time.perf_counter()
    for (u, d), lr in sorted(live_ra.items()):
        an = copy.deepcopy(cache[(u, d)])
        an["employee"] = {**an["employee"], "employee_id": lr["employee_id"]}   # live id
        out = orch.run(lr["employee_id"], d, analysis=an, assessment=lr)
        ctx = out["ctx"]
        assert ctx.risk_assessment_id == lr["id"] and ctx.employee_id == lr["employee_id"]
        for name, res in sorted(out["agents"].items()):
            rows.append(res.to_row(ctx))
            statuses[f"{name}:{res.status}"] = statuses.get(f"{name}:{res.status}", 0) + 1
        det = out["consensus_details"]
        rows.append(out["consensus"].to_row(ctx, details=det))
        completeness[det["assessment_completeness"]] = completeness.get(det["assessment_completeness"], 0) + 1
    report["agent_build"] = {"rows": len(rows), "sec": round(time.perf_counter() - t0, 1),
                             "agent_statuses": dict(sorted(statuses.items())),
                             "consensus_completeness": completeness,
                             "rows_with_narrative": sum(1 for r in rows if (r["details"] or {}).get("narrative_provenance"))}
    leak = [r for r in rows if r["employee_id"] not in {e["id"] for e in live_emps.values()}]
    assert not leak, "row references a non-live employee"

    # 4. persist (bounded batches), repeated for idempotency
    runs = []
    if not args.dry_run:
        for i in range(args.repeat):
            t0 = time.perf_counter()
            res = live.insert_agent_results_batch(rows, batch_size=200)
            res["sec"] = round(time.perf_counter() - t0, 2)
            res["ms_per_row"] = round(1000 * res["sec"] / len(rows), 2)
            runs.append(res)
            print(f"run {i + 1}: {res}")
    report["persist_runs"] = runs

    after = live_state(live, live_emps)
    counts_after = live.table_counts()
    report["live_after"] = {"state": after, "counts": counts_after, "agent_rows_by_name": count_agent_rows(live)}
    report["invariance"] = {
        "assessments_unchanged": before["assessments_fp"] == after["assessments_fp"],
        "alerts_unchanged": before["alerts_fp"] == after["alerts_fp"],
        "alert_statuses": after["alert_statuses"],
        "other_counts_unchanged": all(counts_before[k] == counts_after[k] for k in counts_before
                                      if k not in ("agent_results", "audit_logs")),
        "agent_narratives_rows": counts_after.get("agent_narratives"), "llm_invocations_rows": counts_after.get("llm_invocations"),
        "audit_rows_added": (counts_after.get("audit_logs") or 0) - (counts_before.get("audit_logs") or 0)}
    try:
        report["storage"] = live.storage_usage()
    except Exception as exc:  # noqa: BLE001
        report["storage"] = f"unavailable: {type(exc).__name__}"
    report["peak_rss_mb"] = round(proc.memory_info().rss / 2**20, 1)
    report["total_sec"] = round(time.perf_counter() - t_all, 1)
    (REPORTS_DIR / "agent_persistence_live.json").write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k not in ("live_before",)}, indent=1, default=str)[:4000])


if __name__ == "__main__":
    main()
