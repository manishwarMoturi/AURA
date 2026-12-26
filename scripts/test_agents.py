"""Phase 7a: the four specialized agents (synthetic contracts + real CERT examples)."""

from __future__ import annotations

import copy

from agent_test_common import (EMP, Recorder, cert, cert_analysis, cert_assess, check, expect_raises, first_day, metric,
                               synth_analysis, synth_assessment)

from backend.services.agents.contracts import AGENT_NAMES, DISCLAIMER, AgentResult
from backend.services.agents.context_loader import AgentContextLoader
from backend.services.agents.orchestrator import default_agents

R = Recorder("agents")
AGENTS = default_agents()


class StubRepo:
    def get_risk_config(self, v):
        return {"band_basis": "accumulated"}

    def get_risk_assessments(self, *a, **k):
        return []


def ctx_of(analysis, assessment=None):
    a = assessment if assessment is not None else synth_assessment(analysis["activity_date"])
    return AgentContextLoader(StubRepo()).load(EMP, analysis["activity_date"], analysis=analysis, assessment=a)


def run_all(analysis):
    ctx = ctx_of(analysis)
    return ctx, {n: a.run(ctx) for n, a in AGENTS.items()}


@R.test("exactly four agents with disjoint UEBA metric ownership")
def _():
    check(set(AGENTS) == set(AGENT_NAMES) == {"behavior", "device", "communication", "file_access"})
    owned = [m for a in AGENTS.values() for m in a.ueba_metrics]
    check(len(owned) == len(set(owned)), "a UEBA metric is owned by two agents")
    groups = [g for a in AGENTS.values() for g in a.groups]
    check(len(groups) == len(set(groups)), "a correlated group is split across agents")
    return {n: list(a.ueba_metrics) for n, a in AGENTS.items()}


@R.test("output contract: required fields, statuses, fixed disclaimer, strength range")
def _():
    _, res = run_all(synth_analysis())
    for n, r in res.items():
        d = r.to_dict()
        for k in ("agent", "agent_version", "status", "signal_strength", "finding", "evidence_refs",
                  "historical_context", "data_quality_warnings", "missing_information", "narrative", "llm",
                  "latency_ms", "disclaimer"):
            check(k in d, f"{n} lacks {k}")
        check(r.status in ("ok", "not_available", "insufficient_history", "failed") and r.disclaimer == DISCLAIMER)
        check(r.signal_strength is None or 0 <= r.signal_strength <= 1)
    return {n: r.status for n, r in res.items()}


@R.test("contract invariants refuse a strength for unavailable / failed results and a generated disclaimer")
def _():
    expect_raises(ValueError, lambda: AgentResult("device", "not_available", "x", signal_strength=0.0))
    expect_raises(ValueError, lambda: AgentResult("device", "failed", "x", signal_strength=0.0))
    expect_raises(ValueError, lambda: AgentResult("device", "ok", "x", signal_strength=1.5))
    expect_raises(ValueError, lambda: AgentResult("device", "ok", ""))
    expect_raises(ValueError, lambda: AgentResult("device", "ok", "x", disclaimer="LLM text"))
    expect_raises(ValueError, lambda: AgentResult("consensus", "ok", "x", signal_strength=0.2))
    return "6 refused"


@R.test("normal day: every agent ok, no notable finding, strength 0")
def _():
    _, res = run_all(synth_analysis())
    for n, r in res.items():
        check(r.status == "ok" and not r.notable_metrics and r.signal_strength == 0.0, (n, r.status, r.signal_strength))
        check("no notable deviation" in r.finding, r.finding)
    return "4 ok / 0 findings"


@R.test("unusual device day: device finding, other agents unaffected")
def _():
    an = synth_analysis(overrides={"usb_connect": metric("usb_connect", 6, 0, notable=True),
                                   "usb_connect_after_hours": metric("usb_connect_after_hours", 6, 0, notable=True)})
    _, res = run_all(an)
    d = res["device"]
    check(d.status == "ok" and set(d.notable_metrics) == {"usb_connect", "usb_connect_after_hours"})
    check(0 < d.signal_strength <= 0.5, f"usb is an ordinary group: capped at 0.5, got {d.signal_strength}")
    check(all(not res[n].notable_metrics for n in ("behavior", "communication", "file_access")))
    check("legitimately" in d.finding)
    return f"device strength {d.signal_strength} (ordinary-only cap)"


@R.test("correlated metrics counted once (usb_connect + after-hours USB = one group)")
def _():
    one = synth_analysis(overrides={"usb_connect": metric("usb_connect", 6, 0, notable=True)})
    two = synth_analysis(overrides={"usb_connect": metric("usb_connect", 6, 0, notable=True),
                                    "usb_connect_after_hours": metric("usb_connect_after_hours", 6, 0, notable=True)})
    s1 = AGENTS["device"].run(ctx_of(one)).signal_strength
    s2 = AGENTS["device"].run(ctx_of(two)).signal_strength
    check(abs(s1 - s2) < 1e-9, (s1, s2))
    return f"{s1} == {s2}"


@R.test("decrease is never reported as a notable finding")
def _():
    an = synth_analysis(overrides={"emails_sent": metric("emails_sent", 0, 20, z=-4.0, notable=True)})
    r = AGENTS["communication"].run(ctx_of(an))
    check(not r.notable_metrics and r.signal_strength == 0.0)
    return "ok"


@R.test("cold start: insufficient_history, no strength, no deviation claimed")
def _():
    _, res = run_all(synth_analysis(status_all="insufficient_history"))
    for n, r in res.items():
        check(r.status == "insufficient_history" and r.signal_strength is None, (n, r.status))
        check("No deviation is claimed" in r.finding and any(g["code"] == "no_personal_baseline" for g in r.gaps))
    return "4 insufficient_history"


@R.test("missing primary stream -> not_available (never zero), others still assess")
def _():
    an = synth_analysis(streams={"email": False})
    _, res = run_all(an)
    c = res["communication"]
    check(c.status == "not_available" and c.signal_strength is None and not c.facts)
    check("missing data is not zero activity" in c.finding)
    check(res["device"].status == "ok")
    return c.finding[:90]


@R.test("missing secondary stream is a gap, not a zero")
def _():
    _, res = run_all(synth_analysis(streams={"http": False}))
    b = res["behavior"]
    check(b.status == "ok" and {"code": "stream_missing", "stream": "http"} in b.gaps)
    return "http gap recorded"


@R.test("agent exception -> failed with no strength (others unaffected)")
def _():
    from backend.services.agents.device_agent import DeviceAgent

    class Broken(DeviceAgent):
        def extra_facts(self, ctx):
            raise RuntimeError("simulated failure")
    ctx = ctx_of(synth_analysis())
    d = Broken().run(ctx)
    check(d.status == "failed" and d.signal_strength is None and "no finding is implied" in d.finding, d.status)
    check(AGENTS["file_access"].run(ctx).status == "ok")
    # compact stored UEBA (no direction) cannot be scored: the agents fail rather than report zero
    an = synth_analysis()
    an["behavioral_deviations"]["metrics"] = [{"metric": "usb_connect", "status": "ok", "notable": True,
                                               "current_value": 3.0}]
    check(AGENTS["device"].run(ctx_of(an)).status == "failed")
    return d.error


@R.test("file agent reports extension classes only and never claims content or sensitivity")
def _():
    an = synth_analysis(file={"removable_media_file_copies": 12, "after_hours_file_copies": 3,
                              "extension_counts": {".docx": 5, ".zip": 4, ".exe": 1, ".xyz": 2}},
                        overrides={"removable_media_file_copies": metric("removable_media_file_copies", 12, 0,
                                                                         notable=True)})
    r = AGENTS["file_access"].run(ctx_of(an))
    metrics = {f["metric"] for f in r.facts}
    check({"files_document", "files_archive", "files_executable", "files_other"} <= metrics, metrics)
    check(not any(x in r.finding.lower() for x in (".docx", "confidential", "sensitive file", "secret")))
    check("contents and sensitivity are not observed" in r.finding)
    return sorted(metrics)


@R.test("communication agent uses counts only (no addresses or domains)")
def _():
    r = AGENTS["communication"].run(ctx_of(synth_analysis()))
    text = str(r.facts) + r.finding
    check("@" not in text and ".com" not in text)
    check({"attachment_total_kb", "total_recipients", "email_history_days"} <= {f["metric"] for f in r.facts})
    return "counts only"


@R.test("behavior agent flags the three imperfect HTTP mappings")
def _():
    r = AGENTS["behavior"].run(ctx_of(synth_analysis()))
    check(any(g["code"] == "imperfect_feature_mapping" for g in r.gaps))
    check(any("http" in w.lower() for w in r.data_quality_warnings), r.data_quality_warnings)
    return [g["metric"] for g in r.gaps if g["code"] == "imperfect_feature_mapping"]


@R.test("context is immutable and stripped of role / department")
def _():
    ctx = ctx_of(synth_analysis())
    expect_raises(TypeError, lambda: ctx.analysis.update(x=1) if hasattr(ctx.analysis, "update") else exec("ctx.analysis['x'] = 1", {"ctx": ctx}))
    expect_raises(Exception, lambda: setattr(ctx, "employee_id", "x"))
    check(set(ctx.analysis["employee"]) == {"employee_id", "source_dataset"})
    return "frozen"


@R.test("loader rejects mismatched employee, day or scoring version")
def _():
    an = synth_analysis()
    L = AgentContextLoader(StubRepo())
    expect_raises(ValueError, lambda: L.load(EMP, "2010-06-11", analysis=an, assessment=synth_assessment()))
    expect_raises(ValueError, lambda: L.load(EMP, "2010-06-10", analysis=an,
                                             assessment=synth_assessment(emp="22222222-2222-2222-2222-222222222222")))
    bad = dict(synth_assessment(), scoring_version="risk_v2.0")
    expect_raises(ValueError, lambda: L.load(EMP, "2010-06-10", analysis=an, assessment=bad))
    return "3 refused"


@R.test("strength is descriptive: agents never write to the assessment")
def _():
    a = synth_assessment(band="medium", daily=40.0, acc=55.0)
    an = synth_analysis(overrides={"removable_media_file_copies": metric("removable_media_file_copies", 12, 0,
                                                                         notable=True)})
    ctx = ctx_of(an, a)
    before = dict(ctx.assessment)
    for ag in AGENTS.values():
        ag.run(ctx)
    check(dict(ctx.assessment) == before and a["daily_score"] == 40.0 and a["risk_band"] == "medium")
    return "unchanged"


# --------------------------------------------------------------------------- real CERT
def cert_ctx(user, day):
    c = cert()
    a = cert_assess(user)[day]
    return AgentContextLoader(c["repo"]).load(c["emps"][user]["id"], day,
                                              analysis=copy.deepcopy(cert_analysis(user, day)), assessment=a)


@R.test("CERT normal day JCR0921 2010-08-12: no agent finding, band low", "cert_integration")
def _():
    ctx = cert_ctx("JCR0921", "2010-08-12")
    res = {n: a.run(ctx) for n, a in AGENTS.items()}
    check(all(r.status == "ok" and not r.notable_metrics for r in res.values()), {n: r.status for n, r in res.items()})
    check(ctx.assessment.get("risk_band") == "low", ctx.assessment.get("risk_band"))
    return {n: r.signal_strength for n, r in res.items()}


@R.test("CERT insider day BDV0168 2010-07-30: device and file findings, XGBoost normal", "cert_integration")
def _():
    ctx = cert_ctx("BDV0168", "2010-07-30")
    res = {n: a.run(ctx) for n, a in AGENTS.items()}
    check("usb_connect_after_hours" in res["device"].notable_metrics, res["device"].notable_metrics)
    check("removable_media_file_copies" in res["file_access"].notable_metrics)
    check(ctx.analysis["classification"] == "normal")
    return {n: (r.notable_metrics, r.signal_strength) for n, r in res.items()}


@R.test("CERT cold-start day (first ingested day): insufficient_history for all agents", "cert_integration")
def _():
    day = first_day("JCR0921")
    ctx = cert_ctx("JCR0921", day)
    res = {n: a.run(ctx) for n, a in AGENTS.items()}
    check(all(r.status in ("insufficient_history", "not_available") and r.signal_strength is None
              for r in res.values()), {n: r.status for n, r in res.items()})
    check(ctx.assessment.get("assessment_status") == "incomplete" and ctx.assessment.get("risk_band") is None)
    return f"{day}: {[r.status for r in res.values()]}; band withheld"


@R.test("CERT evidence references are local CERT ids and stay in the agent's own stream", "cert_integration")
def _():
    ctx = cert_ctx("BDV0168", "2010-07-30")
    res = {n: a.run(ctx) for n, a in AGENTS.items()}
    for n, r in res.items():
        allowed = {AGENTS[n].primary_stream, *AGENTS[n].secondary_streams}
        check(set(r.evidence_refs) <= allowed, (n, set(r.evidence_refs)))
    return {n: list(r.evidence_refs) for n, r in res.items()}


if __name__ == "__main__":
    c = R.save()
    raise SystemExit(1 if c["FAIL"] else 0)
