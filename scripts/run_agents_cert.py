"""
Phase 7a: run the deterministic agent graph on the 16-employee CERT subset, offline.

  1. Load the local snapshot IN MEMORY (file not modified), publish the frozen
     risk_v1.0 config and recompute the 671 assessments exactly as the live seeding
     did (same analysis signals). Each day's analysis is computed ONCE and cached;
     the agents reuse it (no repeated inference / SHAP / retrieval).
  2. Read the live risk_v1.0 assessments and alerts (READ ONLY) and check the local
     values are identical, so the agents see exactly the stored live scores.
  3. Run the LangGraph orchestrator for every assessed day with external LLM calls
     DISABLED (deterministic templates) and persist results to the in-memory
     repository; run it a second time to prove idempotency.
  4. A FakeProvider pass (no network) exercises the full router path on every day.
  5. Verify every daily score, accumulated score, band, status and every alert
     (status, risk score, scoring version) is unchanged locally and live.
Ground-truth labels are used only afterwards, to pick demonstration days and to
describe results; they are never an agent input.

Outputs: data/processed/agent_results/agent_results_cert.jsonl, reports/agent_run_cert.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import socket
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

import psutil  # noqa: E402
import torch  # noqa: E402,F401  (OpenMP order: torch before xgboost)

from backend.core.config import DATA_PROCESSED, FEATURE_EXTRACTION_VERSION, MODEL_VERSION, REPORTS_DIR, SOURCE_DATASET_R42  # noqa: E402
from backend.database.repositories import LocalRepository  # noqa: E402
from backend.services.agents.context_loader import AgentContextLoader  # noqa: E402
from backend.services.agents.orchestrator import AgentOrchestrator  # noqa: E402
from backend.services.agents.persistence import AgentResultService  # noqa: E402
from backend.services.behavioral_analysis import BehavioralAnalysisService  # noqa: E402
from backend.services.llm.configuration import load_llm_settings  # noqa: E402
from backend.services.llm.providers.fake_provider import FakeProvider  # noqa: E402
from backend.services.llm.router import LLMRouter  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine, signal_bundle_from_analysis  # noqa: E402
from backend.services.risk_scoring.persistence import RiskAssessmentService  # noqa: E402

SNAPSHOT = DATA_PROCESSED / "local_db" / "aura_local_db.json"
OUT_DIR = DATA_PROCESSED / "agent_results"
SCORE_KEYS = ("daily_score", "accumulated_score", "risk_band", "assessment_status")


class NetworkGuard:
    """Counts (and refuses) any socket connection attempt while active."""

    def __init__(self):
        self.attempts = []

    def __enter__(self):
        self._orig = socket.socket.connect
        guard = self

        def refuse(sock, addr):
            guard.attempts.append(str(addr)[:60])
            raise ConnectionRefusedError("network disabled by NetworkGuard")
        socket.socket.connect = refuse
        return self

    def __exit__(self, *a):
        socket.socket.connect = self._orig


def score_fingerprint(rows: list[dict]) -> str:
    key = sorted((str(r["employee_id"]), str(r["activity_date"])[:10],
                  *(None if r.get(k) is None else (round(float(r[k]), 4) if "score" in k else r[k]) for k in SCORE_KEYS))
                 for r in rows)
    return hashlib.sha256(json.dumps(key, default=str).encode()).hexdigest()


def alert_fingerprint(alerts: list[dict]) -> str:
    key = sorted((a["detection_id"] if a.get("detection_id") else a["id"], a["status"], a.get("alert_source"),
                  None if a.get("risk_score") is None else round(float(a["risk_score"]), 2),
                  a.get("risk_scoring_version")) for a in alerts)
    return hashlib.sha256(json.dumps(key, default=str).encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-live", action="store_true", help="skip the read-only live comparison")
    args = ap.parse_args()
    proc = psutil.Process()
    t_all = time.perf_counter()
    report: dict = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "external_llm_calls": 0}

    # 1. local snapshot + assessments (analysis cached once per day)
    repo = LocalRepository.load_snapshot(SNAPSHOT)
    svc = BehavioralAnalysisService(repo)
    eng = RiskScoringEngine()
    ras = RiskAssessmentService(repo, eng)
    ras.publish_config()
    employees = repo.list_employees(SOURCE_DATASET_R42)
    by_id = {e["id"]: e for e in employees}
    cache: dict = {}
    t0 = time.perf_counter()
    for e in employees:
        daily = {str(r["activity_date"])[:10]: r for r in
                 repo.get_daily_features(e["id"], "2000-01-01", "2100-01-01", FEATURE_EXTRACTION_VERSION)}

        def sig(det, eid=e["id"]):
            d = str(det["activity_date"])[:10]
            cache[(eid, d)] = svc.analyze(eid, d, persist=False)
            return signal_bundle_from_analysis(cache[(eid, d)])
        ras.assess_employee(e["id"], feature_extraction_version=FEATURE_EXTRACTION_VERSION, model_version=MODEL_VERSION,
                            daily_by_date=daily, signal_fn=sig)
    report["assessment_rebuild_sec"] = round(time.perf_counter() - t0, 1)
    local_assess = [r for e in employees for r in repo.get_risk_assessments(e["id"], scoring_version="risk_v1.0")]
    local_alerts = [a for e in employees for a in repo.get_alerts(employee_id=e["id"])]
    report["local"] = {"assessments": len(local_assess), "alerts": len(local_alerts), "analyses_cached": len(cache)}
    fp_before = score_fingerprint([{**r, "employee_id": by_id[r["employee_id"]]["source_user_id"]} for r in local_assess])
    alerts_local_before = alert_fingerprint(local_alerts)

    # 2. live comparison (read only)
    live = {"checked": False}
    if not args.no_live:
        from backend.database.repositories import SupabaseRepository
        lrepo = SupabaseRepository(actor="aura-agents-readonly")
        lemps = {e["source_user_id"]: e for e in lrepo.list_employees(SOURCE_DATASET_R42)}
        live_rows = [{**r, "employee_id": u} for u, e in lemps.items()
                     for r in lrepo.get_risk_assessments(e["id"], scoring_version="risk_v1.0")]
        live_alerts = [a for e in lemps.values() for a in lrepo.get_alerts(employee_id=e["id"])]
        live = {"checked": True, "assessments": len(live_rows), "alerts": len(live_alerts),
                "score_fingerprint_before": score_fingerprint(live_rows),
                "alert_fingerprint_before": alert_fingerprint(
                    [{**a, "detection_id": None, "id": f"{a.get('alert_source')}|{a.get('risk_score')}|{i}"}
                     for i, a in enumerate(sorted(live_alerts, key=lambda a: (a.get('alert_source'), str(a.get('risk_score')))))]),
                "counts_before": lrepo.table_counts()}
        live["local_equals_live_scores"] = live["score_fingerprint_before"] == fp_before
        lmap = {(r["employee_id"], str(r["activity_date"])[:10]): r for r in live_rows}
        diffs = 0
        for r in local_assess:
            lr = lmap.get((by_id[r["employee_id"]]["source_user_id"], str(r["activity_date"])[:10]))
            if lr is None or any((lr.get(k) is None) != (r.get(k) is None) or
                                 (r.get(k) is not None and (abs(float(lr[k]) - float(r[k])) > 1e-4 if "score" in k
                                                            else lr[k] != r[k])) for k in SCORE_KEYS):
                diffs += 1
        live["per_day_differences"] = diffs

    # 3. agent graph, templates only (external calls disabled), persisted in memory, twice
    tmp_cache = Path(tempfile.mkdtemp(prefix="aura_llm_cache_"))
    settings_off = load_llm_settings(external_allowed=False, allowed_providers=(), cache_dir=tmp_cache)
    loader = AgentContextLoader(repo)
    persist = AgentResultService(repo)
    router_off = LLMRouter(settings_off, audit=persist.invocation_sink())
    orch = AgentOrchestrator(loader=loader, router=router_off, persistence=persist)
    assess_by_key = {(r["employee_id"], str(r["activity_date"])[:10]): r for r in local_assess}
    rows_out, per_day, timings = [], [], Counter()
    status_counts, strength = Counter(), {a: [] for a in ("behavior", "device", "communication", "file_access")}
    disagreements, n_findings_domains, failures = Counter(), Counter(), []
    variations, completeness, engine_only = Counter(), Counter(), Counter()
    rss_peak = proc.memory_info().rss
    with NetworkGuard() as guard:
        for run in (1, 2):
            t_run = time.perf_counter()
            created = existing = 0
            for (eid, d), a in sorted(assess_by_key.items(), key=lambda kv: (kv[0][0], kv[0][1])):
                out = orch.run(eid, d, analysis=cache[(eid, d)], assessment=a)
                p = out["persisted"] or {}
                created += p.get("created", 0)
                existing += p.get("existing", 0)
                if run == 1:
                    for k, v in out["timings_ms"].items():
                        timings[k] += v
                    for n, r in out["agents"].items():
                        status_counts[(n, r.status)] += 1
                        if r.signal_strength is not None:
                            strength[n].append(r.signal_strength)
                        if r.status == "failed":
                            failures.append({"employee": by_id[eid]["source_user_id"], "date": d, "agent": n,
                                             "error": r.error})
                    det = out["consensus_details"]
                    for x in det["disagreements"]:
                        disagreements[x] += 1
                    n_findings_domains[det["n_unique_finding_domains"]] += 1
                    for x in det.get("variations", []):
                        variations[x] += 1
                    completeness[det.get("assessment_completeness")] += 1
                    eo = (det.get("risk_engine_evidence") or {}).get("engine_domains_without_agent_finding") or []
                    engine_only["any" if eo else "none"] += 1
                    per_day.append({"employee": by_id[eid]["source_user_id"], "date": d,
                                    "risk_band": a.get("risk_band"), "assessment_status": a["assessment_status"],
                                    "xgb": det["xgboost_classification"], "domains": det["domains_with_findings"],
                                    "disagreements": det["disagreements"],
                                    "agents": {n: [r.status, r.signal_strength, r.notable_metrics]
                                               for n, r in out["agents"].items()}})
                    for n, r in out["agents"].items():
                        rows_out.append({"employee": by_id[eid]["source_user_id"], **r.to_row(out["ctx"])})
                    rows_out.append({"employee": by_id[eid]["source_user_id"],
                                     **out["consensus"].to_row(out["ctx"], details={k: v for k, v in det.items()})})
                    rss_peak = max(rss_peak, proc.memory_info().rss)
            report[f"agent_run_{run}"] = {"days": len(assess_by_key), "created": created, "existing": existing,
                                          "sec": round(time.perf_counter() - t_run, 2)}
        report["network_attempts_while_disabled"] = len(guard.attempts)

        # 4. FakeProvider pass: full router path (policy on, fake transport), no network
        fake_g, fake_m = FakeProvider("groq", "fake-groq"), FakeProvider("gemini", "fake-gemini")
        settings_fake = load_llm_settings(external_allowed=True, allowed_providers=("groq", "gemini"),
                                          cache_dir=Path(tempfile.mkdtemp(prefix="aura_llm_fake_")),
                                          daily_request_budget=100000)
        settings_fake.providers["groq"] = settings_fake.providers["groq"].__class__("groq", "fake-groq", None, 1e9, 1e12, 10**9)
        settings_fake.providers["gemini"] = settings_fake.providers["gemini"].__class__("gemini", "fake-gemini", None, 1e9, 1e12, 10**9)
        router_fake = LLMRouter(settings_fake, providers={"groq": fake_g, "gemini": fake_m})
        orch_fake = AgentOrchestrator(loader=loader, router=router_fake, persistence=None)
        t_f = time.perf_counter()
        fake_status = Counter()
        for (eid, d), a in sorted(assess_by_key.items()):
            out = orch_fake.run(eid, d, analysis=cache[(eid, d)], assessment=a)
            for r in list(out["agents"].values()) + [out["consensus"]]:
                fake_status[(r.llm or {}).get("status", "no_facts")] += 1
        report["fake_provider_pass"] = {
            "sec": round(time.perf_counter() - t_f, 2), "narrative_statuses": dict(fake_status),
            "fake_groq_calls": len(fake_g.calls), "fake_gemini_calls": len(fake_m.calls),
            "routing_note": "agent narratives -> groq first, case summaries -> gemini first",
            "network_attempts": len(guard.attempts)}
        report["network_attempts_total_offline"] = len(guard.attempts)

    # 5. invariance
    local_after = [r for e in employees for r in repo.get_risk_assessments(e["id"], scoring_version="risk_v1.0")]
    alerts_after = [a for e in employees for a in repo.get_alerts(employee_id=e["id"])]
    report["invariance_local"] = {
        "scores_unchanged": score_fingerprint([{**r, "employee_id": by_id[r["employee_id"]]["source_user_id"]}
                                               for r in local_after]) == fp_before,
        "alerts_unchanged": alert_fingerprint(alerts_after) == alerts_local_before,
        "n_assessments": len(local_after), "n_alerts": len(alerts_after)}
    if live["checked"]:
        lrepo = SupabaseRepository(actor="aura-agents-readonly")
        lemps = {e["source_user_id"]: e for e in lrepo.list_employees(SOURCE_DATASET_R42)}
        live_rows2 = [{**r, "employee_id": u} for u, e in lemps.items()
                      for r in lrepo.get_risk_assessments(e["id"], scoring_version="risk_v1.0")]
        live_alerts2 = [a for e in lemps.values() for a in lrepo.get_alerts(employee_id=e["id"])]
        live["score_fingerprint_after"] = score_fingerprint(live_rows2)
        live["alert_fingerprint_after"] = alert_fingerprint(
            [{**a, "detection_id": None, "id": f"{a.get('alert_source')}|{a.get('risk_score')}|{i}"}
             for i, a in enumerate(sorted(live_alerts2, key=lambda a: (a.get('alert_source'), str(a.get('risk_score')))))])
        live["alert_statuses_after"] = dict(Counter(a["status"] for a in live_alerts2))
        live["counts_after"] = lrepo.table_counts()
        live["scores_unchanged"] = live["score_fingerprint_after"] == live["score_fingerprint_before"]
        live["alerts_unchanged"] = live["alert_fingerprint_after"] == live["alert_fingerprint_before"]
        live["counts_unchanged"] = {k: v for k, v in live["counts_after"].items()
                                    if live["counts_before"].get(k) != v} or "all identical"
    report["live_readonly"] = live

    # summaries
    import numpy as np
    report["agent_status_counts"] = {f"{a}:{s}": n for (a, s), n in sorted(status_counts.items())}
    report["signal_strength"] = {a: {"n": len(v), "mean": round(float(np.mean(v)), 4) if v else None,
                                     "p50": round(float(np.median(v)), 4) if v else None,
                                     "share_zero": round(float(np.mean(np.array(v) == 0)), 4) if v else None,
                                     "max": round(float(np.max(v)), 4) if v else None} for a, v in strength.items()}
    report["consensus_disagreements"] = dict(disagreements)
    report["consensus_variations"] = dict(variations)
    report["consensus_completeness"] = dict(completeness)
    report["days_with_engine_domain_without_agent_finding"] = dict(engine_only)
    report["unique_finding_domains_per_day"] = {str(k): v for k, v in sorted(n_findings_domains.items())}
    report["agent_failures"] = failures[:20]
    report["n_agent_failures"] = len(failures)
    n = len(assess_by_key)
    report["mean_timings_ms_per_day"] = {k: round(v / n, 2) for k, v in timings.items()}
    report["invocation_records"] = dict(Counter(r["status"] for r in repo.llm_invocations))
    report["repo_counts_after"] = repo.table_counts()
    report["peak_rss_mb"] = round(rss_peak / 2**20, 1)
    report["total_sec"] = round(time.perf_counter() - t_all, 1)

    # offline-only description against ground truth (never an input)
    import pandas as pd
    gt = pd.read_parquet(DATA_PROCESSED / "ueba_subset" / "ground_truth_eval_only.parquet")
    pos = {(u, str(d)[:10]) for u, d in zip(gt.user, gt.date)}
    rows = []
    for x in per_day:
        lab = int((x["employee"], x["date"]) in pos)
        rows.append({"label": lab, "any_finding": bool(x["domains"]), "n_domains": len(x["domains"])})
    df = pd.DataFrame(rows)
    report["ground_truth_description_offline_only"] = {
        "note": "labels used only to describe results after the run; never an agent input",
        "insider_days": int(df.label.sum()), "normal_days": int((1 - df.label).sum()),
        "share_with_any_agent_finding": {"insider_days": round(float(df[df.label == 1].any_finding.mean()), 3),
                                         "normal_days": round(float(df[df.label == 0].any_finding.mean()), 3)},
        "mean_unique_finding_domains": {"insider_days": round(float(df[df.label == 1].n_domains.mean()), 3),
                                        "normal_days": round(float(df[df.label == 0].n_domains.mean()), 3)}}
    report["per_day_sample"] = per_day[:3]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUT_DIR / "agent_results_cert.jsonl", "w", encoding="utf-8") as f:
        for r in rows_out:
            f.write(json.dumps(r, default=str) + "\n")
    (OUT_DIR / "per_day_summary.json").write_text(json.dumps(per_day, default=str), encoding="utf-8")
    (REPORTS_DIR / "agent_run_cert.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("local", "agent_run_1", "agent_run_2", "invariance_local",
                                             "network_attempts_total_offline", "agent_status_counts",
                                             "consensus_disagreements", "n_agent_failures", "mean_timings_ms_per_day",
                                             "peak_rss_mb", "total_sec", "ground_truth_description_offline_only")},
                     indent=1, default=str))
    print(json.dumps({k: v for k, v in live.items() if "fingerprint" not in k}, indent=1, default=str))
    print(json.dumps(report["fake_provider_pass"], default=str))


if __name__ == "__main__":
    main()
