"""Phase 7a: LangGraph orchestration (parallelism, reducers, isolation, single context load,
temporal cutoff, routing/fallback through the graph, risk invariance on CERT days)."""

from __future__ import annotations

import copy
import json
import tempfile
import threading
import time
from pathlib import Path

from agent_test_common import (EMP, NetworkGuard, Recorder, cert, cert_analysis, cert_assess, check, expect_raises,
                               metric, synth_analysis, synth_assessment)

from backend.core.config import REPORTS_DIR
from backend.services.agents.context_loader import AgentContextLoader
from backend.services.agents.orchestrator import AgentOrchestrator, _merge, default_agents
from backend.services.llm.configuration import ProviderSettings, load_llm_settings
from backend.services.llm.contracts import ProviderTimeout
from backend.services.llm.providers.fake_provider import FakeProvider
from backend.services.llm.rate_limiter import DailyBudget
from backend.services.llm.router import LLMRouter

R = Recorder("agent_orchestration")
TMP = Path(tempfile.mkdtemp(prefix="aura_orch_test_"))
FILE = {"removable_media_file_copies": metric("removable_media_file_copies", 15, 0, notable=True)}


class StubRepo:
    def get_risk_config(self, v):
        return {"band_basis": "accumulated"}

    def get_risk_assessments(self, *a, **k):
        return []


class CountingService:
    def __init__(self, analysis):
        self.analysis, self.calls = analysis, 0

    def analyze(self, employee_id, activity_date, persist=False):
        self.calls += 1
        return copy.deepcopy(self.analysis)


def loader(analysis=None):
    return AgentContextLoader(StubRepo(), CountingService(analysis or synth_analysis()))


def router(external=False, groq=None, gemini=None, n=[0]):
    n[0] += 1
    s = load_llm_settings(external_allowed=external, allowed_providers=("groq", "gemini"),
                          cache_dir=TMP / f"cache{n[0]}", daily_request_budget=1000, breaker_failures=1000,
                          providers={"groq": ProviderSettings("groq", "fake-groq", "dummy", 1e5, 1e9, 1000),
                                     "gemini": ProviderSettings("gemini", "fake-gemini", "dummy", 1e5, 1e9, 1000)})
    provs = {} if not external else {"groq": groq or FakeProvider("groq"), "gemini": gemini or FakeProvider("gemini")}
    return LLMRouter(s, provs, budget=DailyBudget(1000, None), sleep=lambda d: None)


def run(orch, analysis=None, assessment=None):
    an = analysis or synth_analysis()
    return orch.run(EMP, an["activity_date"], analysis=an, assessment=assessment or synth_assessment(an["activity_date"]))


@R.test("compiled LangGraph StateGraph with the required nodes and fan-out")
def _():
    o = AgentOrchestrator(loader())
    nodes = set(o.graph.get_graph().nodes)
    need = {"load_context", "behavior", "device", "communication", "file_access", "validate", "consensus",
            "case_summary", "persist"}
    check(need <= nodes, nodes)
    edges = {(e.source, e.target) for e in o.graph.get_graph().edges}
    check(all(("load_context", a) in edges and (a, "validate") in edges
              for a in ("behavior", "device", "communication", "file_access")), edges)
    return sorted(nodes)


@R.test("context is loaded once per day and shared by all four agents")
def _():
    L = loader()
    o = AgentOrchestrator(L, router())
    out = o.run(EMP, "2010-06-10", assessment=synth_assessment())
    check(L.svc.calls == 1 and L.n_analyze_calls == 1, L.svc.calls)
    check(len(out["agents"]) == 4 and out["timings_ms"]["load_context_ms"] >= 0)
    return f"analyze calls {L.svc.calls}"


@R.test("agents run in parallel; concurrency is bounded by max_concurrency")
def _():
    active, peak, lock = [0], [0], threading.Lock()

    def slow(agent):
        orig = agent._run

        def wrapped(ctx):
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            time.sleep(0.25)
            with lock:
                active[0] -= 1
            return orig(ctx)
        agent._run = wrapped
        return agent

    agents = {n: slow(a) for n, a in default_agents().items()}
    t = time.perf_counter()
    run(AgentOrchestrator(loader(), agents=agents, max_concurrency=4))
    par, p4 = time.perf_counter() - t, peak[0]
    peak[0] = 0
    agents = {n: slow(a) for n, a in default_agents().items()}
    t = time.perf_counter()
    run(AgentOrchestrator(loader(), agents=agents, max_concurrency=1))
    ser, p1 = time.perf_counter() - t, peak[0]
    check(p4 >= 2 and par < 0.9, (p4, par))
    check(p1 == 1 and ser >= 1.0, (p1, ser))
    return f"max_concurrency 4: peak {p4}, {par:.2f}s; max_concurrency 1: peak {p1}, {ser:.2f}s"


@R.test("state reducer refuses two branches writing the same key")
def _():
    check(_merge({"a": 1}, {"b": 2}) == {"a": 1, "b": 2})
    expect_raises(ValueError, lambda: _merge({"device": 1}, {"device": 2}))
    return "conflict raises"


@R.test("one agent raising does not stop the others (failed, no strength)")
def _():
    agents = default_agents()

    def boom(ctx):
        raise RuntimeError("agent crashed")
    agents["communication"].run = boom
    out = run(AgentOrchestrator(loader(), router(), agents=agents), synth_analysis(overrides=FILE))
    a = out["agents"]
    check(a["communication"].status == "failed" and a["communication"].signal_strength is None)
    check(a["file_access"].status == "ok" and a["file_access"].notable_metrics)
    check(out["consensus_details"]["failed_agents"] == ["communication"] and out["errors"])
    return out["errors"]


@R.test("validation node fails a result that claims another agent's metric")
def _():
    agents = default_agents()
    orig = agents["device"]._run

    def poach(ctx):
        r = orig(ctx)
        r.facts.append({"key": "x", "kind": "deviation", "metric": "emails_sent", "value": 9.0, "unit": "count"})
        return r
    agents["device"]._run = poach
    out = run(AgentOrchestrator(loader(), agents=agents))
    check(out["agents"]["device"].status == "failed" and "ownership" in out["agents"]["device"].error)
    return out["validation"]["device"]


@R.test("temporal cutoff: same-day/future memory and later reviews excluded before agents run")
def _():
    mem = {"same_employee": [{"activity_date": "2010-06-01", "similarity": 0.8},
                             {"activity_date": "2010-06-10", "similarity": 0.99},
                             {"activity_date": "2010-06-20", "similarity": 0.95}],
           "reviewed_incidents": [{"activity_date": "2010-05-01", "reviewed_at": "2010-06-15T10:00:00+00:00",
                                   "review_outcome": "confirmed_relevant"}],
           "historical_patterns": [], "feedback_cutoff_utc": "2010-06-10T00:00:00+00:00"}
    out = run(AgentOrchestrator(loader()), synth_analysis(memory=mem))
    sim = out["ctx"].analysis["similar_historical_activity"]
    check([m["activity_date"] for m in sim["same_employee"]] == ["2010-06-01"])
    check(sim["reviewed_incidents"][0]["review_outcome"] is None)
    check(out["ctx"].cutoff_warnings and any("temporal cutoff" in u for u in out["consensus_details"]["uncertainty"]))
    return out["ctx"].cutoff_warnings[0]


@R.test("external calls off: narratives are deterministic templates, zero sockets")
def _():
    with NetworkGuard() as ng:
        out = run(AgentOrchestrator(loader(), router(external=False)), synth_analysis(overrides=FILE))
    for n, r in out["agents"].items():
        if r.facts:
            check(r.narrative is not None and r.llm["provider"] == "template" and r.llm["status"] == "policy_blocked")
    check(out["case_summary"]["provenance"]["provider"] == "template" and not ng.attempts)
    return "templates only"


@R.test("FakeProvider through the graph: agent narratives via Groq, case summary via Gemini")
def _():
    g, m = FakeProvider("groq"), FakeProvider("gemini")
    with NetworkGuard() as ng:
        out = run(AgentOrchestrator(loader(), router(True, g, m)), synth_analysis(overrides=FILE))
    provs = {r.llm["provider"] for r in out["agents"].values() if r.facts}
    check(provs == {"groq"} and out["case_summary"]["provenance"]["provider"] == "gemini", provs)
    check(not ng.attempts)
    check(all(c["task"] == "agent_narrative" for c in g.calls) and all(c["task"] == "case_summary" for c in m.calls))
    return f"groq {len(g.calls)} calls, gemini {len(m.calls)}"


@R.test("provider timeouts inside the graph fall back to templates; findings unchanged")
def _():
    g = FakeProvider("groq", default=lambda r: ProviderTimeout("t"))
    m = FakeProvider("gemini", default=lambda r: ProviderTimeout("t"))
    base = run(AgentOrchestrator(loader()), synth_analysis(overrides=FILE))
    out = run(AgentOrchestrator(loader(), router(True, g, m)), synth_analysis(overrides=FILE))
    for n in base["agents"]:
        check(base["agents"][n].finding == out["agents"][n].finding
              and base["agents"][n].signal_strength == out["agents"][n].signal_strength)
    check(out["agents"]["file_access"].llm["status"] == "fallback_template")
    return "fallback_template, findings identical"


@R.test("ungrounded provider output is never attached as a narrative")
def _():
    bad = json.dumps({"summary": "The employee is malicious (97% probability).", "claims": [], "data_gaps": []})
    g, m = FakeProvider("groq", default=bad), FakeProvider("gemini", default=bad)
    out = run(AgentOrchestrator(loader(), router(True, g, m)), synth_analysis(overrides=FILE))
    for r in out["agents"].values():
        if r.narrative:
            check("malicious" not in json.dumps(r.narrative) and r.llm["provider"] == "template")
    return "templates attached"


@R.test("agent narratives are built only from deterministic facts (no cross-provider text)")
def _():
    g, m = FakeProvider("groq"), FakeProvider("gemini")
    run(AgentOrchestrator(loader(), router(True, g, m)), synth_analysis(overrides=FILE))
    for c in m.calls:
        check("summary" not in json.loads(c["payload_json"]).get("agents", [{}])[0], "narrative forwarded")
    return "case payload has facts only"


@R.test("CERT days through the graph: stored scores and bands unchanged", "cert_integration")
def _():
    c = cert()
    days = [("BDV0168", "2010-07-30"), ("JCR0921", "2010-08-12")]
    fp = lambda a: (a["daily_score"], a["accumulated_score"], a["risk_band"], a["assessment_status"])  # noqa: E731
    before = {k: fp(cert_assess(k[0])[k[1]]) for k in days}
    orch = AgentOrchestrator(AgentContextLoader(c["repo"]), router(False))
    for u, d in days:
        orch.run(c["emps"][u]["id"], d, analysis=copy.deepcopy(cert_analysis(u, d)), assessment=cert_assess(u)[d])
    after = {k: fp(c["repo"].get_risk_assessments(c["emps"][k[0]]["id"], scoring_version="risk_v1.0") and
                   {str(r["activity_date"])[:10]: r for r in
                    c["repo"].get_risk_assessments(c["emps"][k[0]]["id"], scoring_version="risk_v1.0")}[k[1]])
             for k in days}
    check(before == after, (before, after))
    return {f"{u} {d}": before[(u, d)] for u, d in days}


@R.test("full 16-employee CERT run: 671 days x2, 0 failures, scores and alerts unchanged (local + live)",
        "cert_integration")
def _():
    rep = json.loads((REPORTS_DIR / "agent_run_cert.json").read_text(encoding="utf-8"))
    loc, live = rep["invariance_local"], rep["live_readonly"]
    check(loc["scores_unchanged"] is True and loc["alerts_unchanged"] is True and loc["n_assessments"] == 671, loc)
    check(live["checked"] and live["scores_unchanged"] and live["alerts_unchanged"]
          and live["local_equals_live_scores"] and live["per_day_differences"] == 0, "live invariance")
    check(live["score_fingerprint_before"] == live["score_fingerprint_after"]
          and live["alert_fingerprint_before"] == live["alert_fingerprint_after"])
    check(live["alert_statuses_after"] == {"open": 24})
    check(rep["agent_run_1"]["created"] == 3355 and rep["agent_run_2"]["created"] == 0
          and rep["agent_run_2"]["existing"] == 3355)
    check(rep["n_agent_failures"] == 0 and rep["external_llm_calls"] == 0
          and rep["network_attempts_total_offline"] == 0)
    return {"score_fingerprint": live["score_fingerprint_after"][:16], "alerts": live["alert_statuses_after"],
            "run1_created": 3355, "run2_created": 0}


if __name__ == "__main__":
    c = R.save()
    raise SystemExit(1 if c["FAIL"] else 0)
