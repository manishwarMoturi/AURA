"""Phase 7a: deterministic consensus (synthetic + real CERT disagreement cases)."""

from __future__ import annotations

import copy

from agent_test_common import (EMP, Recorder, cert, cert_analysis, cert_assess, check, metric, synth_analysis,
                               synth_assessment)

from backend.services.agents.consensus import build_consensus
from backend.services.agents.contracts import AgentResult
from backend.services.agents.context_loader import AgentContextLoader
from backend.services.agents.orchestrator import default_agents

R = Recorder("agent_consensus")
AGENTS = default_agents()


class StubRepo:
    def get_risk_config(self, v):
        return {"band_basis": "accumulated"}

    def get_risk_assessments(self, *a, **k):
        return []


def consensus_for(an, assessment=None, replace=None):
    ctx = AgentContextLoader(StubRepo()).load(EMP, an["activity_date"], analysis=an,
                                              assessment=assessment or synth_assessment(an["activity_date"]))
    res = {n: a.run(ctx) for n, a in AGENTS.items()}
    res.update(replace or {})
    return ctx, res, *build_consensus(ctx, res)


USB2 = {"usb_connect": metric("usb_connect", 6, 0, notable=True),
        "usb_connect_after_hours": metric("usb_connect_after_hours", 6, 0, notable=True)}
FILE = {"removable_media_file_copies": metric("removable_media_file_copies", 15, 0, notable=True)}


@R.test("normal day: no findings, no disagreement, consensus carries no strength")
def _():
    _, _, cons, d = consensus_for(synth_analysis())
    check(cons.signal_strength is None and d["disagreements"] == ["none"] and d["n_unique_finding_domains"] == 0)
    check("none reports activity notably above" in cons.finding and d["assessment_completeness"] == "complete")
    return cons.finding[:100]


@R.test("domains are counted, not agents (two USB metrics -> one device domain)")
def _():
    _, _, _, d = consensus_for(synth_analysis(overrides=USB2))
    check(d["domains_with_findings"] == ["device"] and d["n_unique_finding_domains"] == 1, d["domains_with_findings"])
    return d["domains_with_findings"]


@R.test("device + file findings -> two domains, no shared domain")
def _():
    _, _, _, d = consensus_for(synth_analysis(overrides={**USB2, **FILE}))
    check(d["domains_with_findings"] == ["device", "file"] and d["shared_domains"] == [])
    return d["domains_with_findings"]


@R.test("agent finding without model flag is reported as a disagreement")
def _():
    _, _, _, d = consensus_for(synth_analysis(overrides=FILE, xgb_class="normal"))
    check("agent_finding_without_model_flag" in d["disagreements"], d["disagreements"])
    return d["disagreements"]


@R.test("model flag without agent finding is reported as a disagreement")
def _():
    _, _, _, d = consensus_for(synth_analysis(xgb_class="suspicious"))
    check("model_flag_without_agent_finding" in d["disagreements"], d["disagreements"])
    return d["disagreements"]


@R.test("cross-domain strength variation is informational, not a disagreement (v1.1)")
def _():
    over = {**FILE, "logon_count": metric("logon_count", 1, 1, z=0.0)}
    _, res, _, d = consensus_for(synth_analysis(overrides=over))
    check(d["variations"] == ["cross_domain_strength_variation"], d["variations"])
    check("agents_differ_in_strength" not in d["disagreements"] and "cross_domain_strength_variation"
          not in d["disagreements"], d["disagreements"])
    return {"variations": d["variations"], "disagreements": d["disagreements"]}


@R.test("completeness: all cold start -> not_assessed, distinct from an assessed day with no findings (v1.1)")
def _():
    _, _, cons, d = consensus_for(synth_analysis(status_all="insufficient_history"))
    check(d["assessment_completeness"] == "not_assessed" and cons.status == "insufficient_history", cons.status)
    check("No agent could assess this day" in cons.finding and "none reports" not in cons.finding)
    check(d["disagreements"] == ["none"])
    _, _, cons2, d2 = consensus_for(synth_analysis())
    check(d2["assessment_completeness"] == "complete" and cons2.status == "ok")
    check("4 agent(s) assessed this day; none reports" in cons2.finding, cons2.finding)
    return f"{cons.finding[:70]} | {cons2.finding[:70]}"


@R.test("completeness: some agents missing -> incomplete; all failed -> failed (v1.1)")
def _():
    _, _, c1, d1 = consensus_for(synth_analysis(streams={"email": False}))
    check(d1["assessment_completeness"] == "incomplete" and c1.status == "ok")
    rep = {n: AgentResult(n, "failed", f"{n} failed.") for n in AGENTS}
    _, _, c2, d2 = consensus_for(synth_analysis(), replace=rep)
    check(d2["assessment_completeness"] == "failed" and c2.status == "failed")
    return "incomplete / failed"


@R.test("risk-engine corroborating domains shown next to agent finding domains (v1.1)")
def _():
    a = synth_assessment(band="critical", daily=97.0, acc=52.0)
    a["contributions"] = [{"source": "xgboost", "status": "ok", "contribution": 0.82, "evidence_domains": ["device", "logon"]},
                          {"source": "ueba", "status": "ok", "contribution": 0.84, "evidence_domains": ["email"]},
                          {"source": "isolation_forest", "status": "ok", "contribution": 0.0, "evidence_domains": ["http"]}]
    a["corroboration"] = {"corroborated": True, "n_sources_above_cutoff": 2}
    over = {"external_recipient_count": metric("external_recipient_count", 20, 3.5, z=3.7, notable=True)}
    _, _, cons, d = consensus_for(synth_analysis(overrides=over), assessment=a)
    e = d["risk_engine_evidence"]
    check(e["engine_domains"] == ["device", "email", "logon"] and e["engine_domains_without_agent_finding"] == ["device", "logon"], e)
    check("also cites device, logon" in cons.finding, cons.finding)
    return e["engine_domains_without_agent_finding"]


@R.test("missing and failed agents become uncertainty, never zero findings")
def _():
    failed = AgentResult("device", "failed", "device agent failed; no finding is implied.",
                         gaps=[{"code": "agent_failed", "agent": "device"}])
    _, _, cons, d = consensus_for(synth_analysis(streams={"email": False}), replace={"device": failed})
    check(d["failed_agents"] == ["device"] and d["missing"] == {"communication": "not_available"})
    check(any("failed agents" in u for u in d["uncertainty"]) and any("communication" in u for u in d["uncertainty"]))
    check("could not assess" in cons.finding)
    return d["uncertainty"][:2]


@R.test("all agents failed -> consensus status failed (no verdict)")
def _():
    rep = {n: AgentResult(n, "failed", f"{n} failed.") for n in AGENTS}
    _, _, cons, d = consensus_for(synth_analysis(), replace=rep)
    check(cons.status == "failed" and cons.signal_strength is None)
    return cons.status


@R.test("shared event references across agents are detected")
def _():
    over = synth_analysis()
    ctx, res, _, _ = consensus_for(over)
    res["device"].evidence_refs = {"device": {"ids": ["{SAME-EVENT1234-0000AAAA}"]}}
    res["file_access"].evidence_refs = {"file": {"ids": ["{SAME-EVENT1234-0000AAAA}"]}}
    _, d = build_consensus(ctx, res)
    check(d["shared_event_refs"] == ["{SAME-EVENT1234-0000AAAA}"])
    return d["shared_event_refs"]


@R.test("no majority vote and no corroboration claim from agent agreement")
def _():
    _, _, cons, d = consensus_for(synth_analysis(overrides={**USB2, **FILE}))
    check("not counted as corroboration" in d["corroboration_note"] and "no determination" in d["no_verdict"])
    for w in ("malicious", "guilty", "majority", "insider threat confirmed"):
        check(w not in cons.finding.lower(), w)
    return d["corroboration_note"][:80]


@R.test("risk_v1.0 context copied read-only and unchanged")
def _():
    a = synth_assessment(band="high", daily=71.2, acc=80.1)
    ctx, _, cons, d = consensus_for(synth_analysis(overrides=FILE), assessment=a)
    rc = d["risk_context"]
    check(rc["daily_score"] == 71.2 and rc["accumulated_score"] == 80.1 and rc["risk_band"] == "high")
    check(rc["band_basis"] == "accumulated" and "band high" in cons.finding)
    check(a == synth_assessment(band="high", daily=71.2, acc=80.1))
    return rc


@R.test("withheld band (incomplete) is shown as withheld, never as low")
def _():
    a = synth_assessment(band=None, status="incomplete", daily=10.0, acc=None)
    _, _, cons, d = consensus_for(synth_analysis(), assessment=a)
    check("band withheld" in cons.finding and "low" not in cons.finding.split("band")[1][:10])
    check(d["risk_context"]["risk_band"] is None)
    return cons.finding[-80:]


def cert_consensus(user, day):
    c = cert()
    a = cert_assess(user)[day]
    ctx = AgentContextLoader(c["repo"]).load(c["emps"][user]["id"], day,
                                             analysis=copy.deepcopy(cert_analysis(user, day)), assessment=a)
    res = {n: ag.run(ctx) for n, ag in AGENTS.items()}
    return ctx, res, *build_consensus(ctx, res)


@R.test("CERT BDV0168 2010-07-30 (insider day, XGBoost normal): multi-domain findings + disagreement",
        "cert_integration")
def _():
    ctx, res, cons, d = cert_consensus("BDV0168", "2010-07-30")
    check({"device", "file"} <= set(d["domains_with_findings"]), d["domains_with_findings"])
    check("agent_finding_without_model_flag" in d["disagreements"])
    check(d["assessment_completeness"] == "complete")
    rc = d["risk_context"]
    check(rc["band_basis"] == "accumulated" and rc["risk_band"] is not None and rc["daily_score"] > 90, rc)
    return {"domains": d["domains_with_findings"], "disagreements": d["disagreements"],
            "band": rc["risk_band"], "daily": rc["daily_score"], "accumulated": rc["accumulated_score"]}


@R.test("CERT XGBoost-flagged day without agent finding -> model_flag_without_agent_finding", "cert_integration")
def _():
    c = cert()
    found = None
    for user in ("BDV0168", "BTL0226", "CCL0068"):
        for day, a in sorted(cert_assess(user).items()):
            if c["analyses"].get((user, day), {}).get("classification") == "suspicious":
                _, _, _, d = cert_consensus(user, day)
                if "model_flag_without_agent_finding" in d["disagreements"]:
                    found = (user, day)
                    break
        if found:
            break
    check(found is not None, "no such day among the three insiders")
    return found


@R.test("CERT CCL0068 2010-11-29 (critical, offline label normal): engine domains device+logon lack agent findings",
        "cert_integration")
def _():
    ctx, res, cons, d = cert_consensus("CCL0068", "2010-11-29")
    e = d["risk_engine_evidence"]
    check(d["domains_with_findings"] == ["email"], d["domains_with_findings"])
    check(e["corroborated"] is True and {"device", "logon"} <= set(e["engine_domains_without_agent_finding"]), e)
    srcs = {x["source"]: x["contribution"] for x in e["sources_above_cutoff"]}
    check(set(srcs) == {"xgboost", "ueba"}, srcs)
    check(d["risk_context"]["risk_band"] == "critical")
    return {"agent_domains": d["domains_with_findings"], "engine": e["sources_above_cutoff"],
            "engine_only": e["engine_domains_without_agent_finding"]}


@R.test("CERT cold-start day: consensus not_assessed (v1.1)", "cert_integration")
def _():
    from agent_test_common import first_day
    day = first_day("JCR0921")
    _, _, cons, d = cert_consensus("JCR0921", day)
    check(d["assessment_completeness"] == "not_assessed" and cons.status == "insufficient_history")
    return cons.finding[:120]


if __name__ == "__main__":
    c = R.save()
    raise SystemExit(1 if c["FAIL"] else 0)
