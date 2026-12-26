"""Phase 7a demonstrations on real CERT r4.2 days (local snapshot, in memory; nothing written to
Supabase; external LLM calls disabled; FakeProvider for the failure / fallback cases).

Writes reports/agent_demonstrations.json. Evidence references and local keys are kept in the
local report only; ground truth is attached as an offline label for the reader, never an input."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agent_test_common import NetworkGuard, cert, cert_analysis, cert_assess, first_day  # noqa: E402

import psutil  # noqa: E402

from backend.core.config import REPORTS_DIR  # noqa: E402
from backend.services.agents.context_loader import AgentContextLoader  # noqa: E402
from backend.services.agents.orchestrator import AgentOrchestrator  # noqa: E402
from backend.services.llm.configuration import ProviderSettings, load_llm_settings  # noqa: E402
from backend.services.llm.contracts import ProviderRateLimited, ProviderTimeout  # noqa: E402
from backend.services.llm.providers.fake_provider import FakeProvider  # noqa: E402
from backend.services.llm.rate_limiter import DailyBudget  # noqa: E402
from backend.services.llm.router import LLMRouter  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="aura_demo_"))


def router(external=False, groq=None, gemini=None, tag="x"):
    s = load_llm_settings(external_allowed=external, allowed_providers=("groq", "gemini"), cache_dir=TMP / tag,
                          providers={"groq": ProviderSettings("groq", "fake-groq", "dummy", 1e5, 1e9),
                                     "gemini": ProviderSettings("gemini", "fake-gemini", "dummy", 1e5, 1e9)})
    provs = {"groq": groq, "gemini": gemini} if external else {}
    return LLMRouter(s, provs, budget=DailyBudget(100, None), sleep=lambda d: None)


def agent_view(r):
    return {"status": r.status, "signal_strength": r.signal_strength, "finding": r.finding,
            "notable_metrics": r.notable_metrics,
            "facts": [{k: f.get(k) for k in ("kind", "metric", "value", "personal_median", "history_days", "direction",
                                             "method") if f.get(k) is not None} for f in r.facts][:8],
            "data_gaps": r.gaps, "data_quality_warnings": r.data_quality_warnings,
            "missing_information": r.missing_information,
            "evidence_refs": {s: {"n": v.get("n"), "first_ids": [i for k, ids in v.items() if k.startswith("ids")
                                                                for i in (ids or [])][:2]}
                              for s, v in r.evidence_refs.items()},
            "narrative": {k: v for k, v in (r.narrative or {}).items() if k != "handles"} or None,
            "narrative_provenance": {k: (r.llm or {}).get(k) for k in ("provider", "model", "status", "attempts",
                                                                       "error_classes", "grounding_passed")},
            "latency_ms": round(r.latency_ms, 2), "disclaimer": r.disclaimer}


def day_view(out, label):
    d = out["consensus_details"]
    return {"label": label, "activity_date": out["activity_date"],
            "xgboost": {"classification": d["xgboost_classification"]},
            "risk_v1.0_context_read_only": d["risk_context"],
            "agents": {n: agent_view(r) for n, r in sorted(out["agents"].items())},
            "consensus": {"finding": out["consensus"].finding, "domains_with_findings": d["domains_with_findings"],
                          "shared_domains": d["shared_domains"], "disagreements": d["disagreements"],
                          "missing": d["missing"], "failed_agents": d["failed_agents"],
                          "uncertainty": d["uncertainty"], "corroboration_note": d["corroboration_note"],
                          "no_verdict": d["no_verdict"]},
            "case_summary": {"narrative": {k: v for k, v in ((out["case_summary"] or {}).get("narrative") or {}).items()
                                           if k != "handles"},
                             "provenance": {k: ((out["case_summary"] or {}).get("provenance") or {}).get(k)
                                            for k in ("provider", "status", "grounding_passed")}},
            "timings_ms": {k: round(v, 2) for k, v in out["timings_ms"].items()}}


def main():
    t0 = time.perf_counter()
    c = cert()
    users = ("JCR0921", "BDV0168", "BTL0226", "CCL0068")
    for u in users:
        cert_assess(u)
    gt = {}
    try:
        import pandas as pd
        g = pd.read_parquet(Path(__file__).resolve().parent.parent / "data/processed/risk_eval/ground_truth_eval_only.parquet")
        gt = {(r.user, str(r.date)[:10]) for r in g.itertuples() if getattr(r, "label", 0) == 1} if {"user", "date"} <= set(g.columns) else set()
    except Exception:  # noqa: BLE001 - optional offline label only
        gt = set()

    def run(u, d, orch):
        return orch.run(c["emps"][u]["id"], d, analysis=copy.deepcopy(cert_analysis(u, d)),
                        assessment=cert_assess(u)[d])

    offline = AgentOrchestrator(AgentContextLoader(c["repo"]), router(False, tag="off"))
    demos = {}
    with NetworkGuard() as ng:
        demos["normal_day"] = day_view(run("JCR0921", "2010-08-12", offline), "normal (non-insider) day")
        demos["insider_day"] = day_view(run("BDV0168", "2010-07-30", offline), "known insider day (offline label)")
        fd = first_day("JCR0921")
        demos["incomplete_cold_start_day"] = day_view(run("JCR0921", fd, offline), "first ingested day (cold start)")
        missed = []
        for u in ("BDV0168", "BTL0226", "CCL0068"):
            for a in c["repo"].get_alerts(employee_id=c["emps"][u]["id"]):
                if a.get("alert_source") == "risk_engine":
                    ra = next(r for r in cert_assess(u).values() if r["id"] == a["risk_assessment_id"])
                    d = str(ra["activity_date"])[:10]
                    v = day_view(run(u, d, offline), "risk-engine review alert on a day XGBoost classified normal")
                    v["employee"] = u
                    v["offline_ground_truth_insider_day"] = (u, d) in gt if gt else "not loaded"
                    missed.append(v)
        demos["xgboost_missed_review_alert_days"] = missed

        # failure / fallback demonstrations on the insider day
        fb = {}
        for name, g, m in (
            ("groq_timeout_then_gemini", FakeProvider("groq", default=lambda r: ProviderTimeout("t")),
             FakeProvider("gemini")),
            ("both_rate_limited_to_template", FakeProvider("groq", default=lambda r: ProviderRateLimited("429", 2.0)),
             FakeProvider("gemini", default=lambda r: ProviderRateLimited("429", 2.0))),
            ("ungrounded_output_rejected", FakeProvider("groq", default=json.dumps(
                {"summary": "The employee is malicious (95% probability) and should be terminated.",
                 "claims": [], "data_gaps": []})), FakeProvider("gemini", default='{"summary": 1}')),
        ):
            o = AgentOrchestrator(AgentContextLoader(c["repo"]), router(True, g, m, tag=name))
            out = run("BDV0168", "2010-07-30", o)
            fb[name] = {"agent_narrative_provenance": {n: {k: (r.llm or {}).get(k) for k in
                                                           ("provider", "status", "attempts", "error_classes")}
                                                       for n, r in out["agents"].items() if r.llm},
                        "case_summary_provenance": {k: out["case_summary"]["provenance"].get(k)
                                                    for k in ("provider", "status", "attempts", "error_classes")},
                        "findings_identical_to_offline": all(
                            out["agents"][n].finding == demos["insider_day"]["agents"][n]["finding"]
                            for n in out["agents"]),
                        "fake_calls": {"groq": len(g.calls), "gemini": len(m.calls)}}
        demos["failure_and_fallback"] = fb
    demos["network_attempts"] = len(ng.attempts)
    demos["external_llm_calls"] = 0
    demos["peak_rss_mb"] = round(psutil.Process().memory_info().rss / 2**20, 1)
    demos["elapsed_sec"] = round(time.perf_counter() - t0, 1)
    demos["note"] = ("Local demonstration on the in-memory CERT snapshot. Scores/bands are copied read-only from "
                     "risk_v1.0 assessments recomputed exactly as the live seeding. Not independent validation.")
    (REPORTS_DIR / "agent_demonstrations.json").write_text(json.dumps(demos, indent=1, default=str), encoding="utf-8")
    print(json.dumps({k: (v if not isinstance(v, (dict, list)) else "...") for k, v in demos.items()}, indent=1))
    print("missed days:", [(m["employee"], m["activity_date"], m["risk_v1.0_context_read_only"]["risk_band"])
                           for m in missed])


if __name__ == "__main__":
    main()
