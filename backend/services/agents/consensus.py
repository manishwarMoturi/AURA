"""
Deterministic consensus view over the four agent results (FR-22/23).

It preserves valid findings, evidence-domain agreement, shared evidence,
disagreements, missing evidence, failed agents and uncertainty. It does NOT vote
and does NOT decide whether anyone is malicious. Agreement between agents is not
counted as corroboration (they read overlapping data); the risk_v1.0 assessment,
whose corroboration is evidence-domain based, is copied read-only and never changed.
"""

from __future__ import annotations

from backend.services.agents.contracts import CONSENSUS_VERSION, AgentContext, AgentResult, thaw
from backend.services.risk_scoring.configuration import GROUP_DOMAIN, UEBA_GROUPS

STRENGTH_SPREAD = 0.5


def metric_domain(metric: str) -> str | None:
    g = UEBA_GROUPS.get(metric)
    return GROUP_DOMAIN.get(g) if g else None


def build_consensus(ctx: AgentContext, results: dict[str, AgentResult]) -> tuple[AgentResult, dict]:
    ok = {n: r for n, r in results.items() if r.status == "ok"}
    with_findings = {n: r for n, r in ok.items() if r.notable_metrics}
    failed = sorted(n for n, r in results.items() if r.status == "failed")
    missing = {n: r.status for n, r in results.items() if r.status in ("not_available", "insufficient_history")}

    # evidence domains of the findings themselves (metric -> domain), counted once each
    finding_domains: dict[str, list[str]] = {}
    for n, r in with_findings.items():
        for m in r.notable_metrics:
            d = metric_domain(m)
            if d:
                finding_domains.setdefault(d, [])
                if n not in finding_domains[d]:
                    finding_domains[d].append(n)
    shared_domains = sorted(d for d, agents in finding_domains.items() if len(agents) > 1)

    # shared event references across agents (should be none: each stream has one owning agent)
    seen, shared_events = {}, set()
    for n, r in results.items():
        for stream, refs in (r.evidence_refs or {}).items():
            ids = [i for k, v in refs.items() if k.startswith("ids") for i in (v or [])]
            for i in ids:
                if i in seen and seen[i] != n:
                    shared_events.add(i)
                seen.setdefault(i, n)

    sup = ctx.analysis.get("supervised") or {}
    xgb_class = ctx.analysis.get("classification")
    # completeness: an all-cold-start day is NOT the same as an assessed day with no findings
    n = len(results)
    if failed and len(failed) == n:
        completeness = "failed"
    elif not ok:
        completeness = "not_assessed"
    elif len(ok) == n:
        completeness = "complete"
    else:
        completeness = "incomplete"

    # model-vs-agent divergence (the only genuine disagreement: agents own disjoint domains,
    # so two agents cannot contradict each other about the same evidence)
    disagreements = []
    if xgb_class == "suspicious" and not with_findings and ok:
        disagreements.append("model_flag_without_agent_finding")
    if with_findings and xgb_class == "normal":
        disagreements.append("agent_finding_without_model_flag")
    # cross-domain strength variation is informational, not a contradiction
    variations = []
    strengths = [r.signal_strength for r in ok.values() if r.signal_strength is not None]
    if len(strengths) >= 2 and max(strengths) - min(strengths) >= STRENGTH_SPREAD:
        variations.append("cross_domain_strength_variation")

    # the risk engine's own corroborating domains (read-only) vs the agents' personal-deviation domains
    a_view = ctx.assessment
    eng_sources = [dict(x) for x in (a_view.get("sources") or ())]
    cut = 0.5
    above = [x for x in eng_sources if x.get("status") == "ok" and (x.get("contribution") or 0) >= cut]
    eng_domains = sorted({d for x in above for d in x.get("evidence_domains") or ()})
    engine_only = sorted(set(eng_domains) - set(finding_domains))
    engine_view = {
        "sources_above_cutoff": [{"source": x["source"], "contribution": round(float(x["contribution"]), 4),
                                  "evidence_domains": list(x.get("evidence_domains") or [])} for x in above],
        "corroborated": (a_view.get("corroboration") or {}).get("corroborated"),
        "engine_domains": eng_domains,
        "engine_domains_without_agent_finding": engine_only,
        "note": ("Engine domains come from each source's evidence (XGBoost: population-level SHAP features; "
                 "UEBA: personal deviations). A domain listed here without an agent finding was not unusual "
                 "for this employee's own history."),
    }

    uncertainty = []
    if missing:
        uncertainty.append("agents without a finding because data or history is missing: "
                           + ", ".join(f"{n} ({s})" for n, s in sorted(missing.items())))
    if failed:
        uncertainty.append("failed agents (no finding implied): " + ", ".join(failed))
    if sup.get("status") != "scored":
        uncertainty.append("XGBoost did not score this day")
    if "behavior" in ok:
        uncertainty.append("three HTTP features (after-hours, job-site, cloud-storage) are only partially verified")
    uncertainty.append("Isolation Forest is experimental (weight 0) and is not interpreted by any agent")
    uncertainty.append("raw CERT r4.2 shares provenance with the model's training data")
    uncertainty += list(ctx.cutoff_warnings)

    a = ctx.assessment
    risk_context = {"scoring_version": ctx.scoring_version, "risk_assessment_id": ctx.risk_assessment_id,
                    "daily_score": a.get("daily_score"), "accumulated_score": a.get("accumulated_score"),
                    "risk_band": a.get("risk_band"), "assessment_status": a.get("assessment_status"),
                    "coverage": a.get("coverage"), "band_basis": ctx.band_basis,
                    "note": "copied read-only from the stored assessment; agents never change it"}
    details = {
        "consensus_version": CONSENSUS_VERSION,
        "valid_findings": [{"agent": n, "notable_metrics": r.notable_metrics, "signal_strength": r.signal_strength,
                            "domains": [metric_domain(m) for m in r.notable_metrics]} for n, r in sorted(with_findings.items())],
        "agents_without_notable_deviation": sorted(set(ok) - set(with_findings)),
        "domains_with_findings": sorted(finding_domains),
        "n_unique_finding_domains": len(finding_domains),
        "shared_domains": shared_domains,
        "shared_event_refs": sorted(shared_events)[:20],
        "assessment_completeness": completeness,
        "disagreements": disagreements or ["none"],
        "variations": variations,
        "risk_engine_evidence": engine_view,
        "missing": missing,
        "failed_agents": failed,
        "uncertainty": uncertainty,
        "corroboration_note": ("Agent agreement is not counted as corroboration. risk_v1.0 corroboration is based on "
                               "non-duplicated evidence domains and is reported in the assessment's contributions."),
        "xgboost_classification": xgb_class,
        "risk_context": risk_context,
        "no_verdict": "The consensus makes no determination about the employee; a human analyst reviews the evidence.",
    }
    if completeness in ("not_assessed", "failed"):
        text = ("No agent could assess this day (" + ("all agents failed" if completeness == "failed" else
                "insufficient personal history or missing data") + "); no finding is made either way.")
    elif with_findings:
        text = (f"{len(with_findings)} agent(s) report activity above the employee's own history, in "
                f"{len(finding_domains)} evidence domain(s): {', '.join(sorted(finding_domains))}.")
    else:
        text = f"{len(ok)} agent(s) assessed this day; none reports activity notably above the employee's own history."
    if disagreements:
        text += " Model/agent disagreement: " + ", ".join(d.replace("_", " ") for d in disagreements) + "."
    if completeness == "incomplete":
        text += f" {len(missing) + len(failed)} agent(s) could not assess (missing data, cold start or failure)."
    if engine_only:
        text += (" The risk engine's corroborating evidence also cites " + ", ".join(engine_only)
                 + ", where no agent found a change from personal history.")
    text += (f" risk_v1.0 context (unchanged): band {a.get('risk_band') or 'withheld'}, "
             f"status {a.get('assessment_status') or 'no assessment'}.")
    status = {"failed": "failed", "not_assessed": ("insufficient_history" if any(
        r.status == "insufficient_history" for r in results.values()) else "not_available")}.get(completeness, "ok")
    res = AgentResult(agent="consensus", status=status, finding=text, agent_version=CONSENSUS_VERSION,
                      domains=tuple(sorted(finding_domains)),
                      gaps=[{"code": "agent_failed", "agent": n} for n in failed],
                      data_quality_warnings=list(ctx.cutoff_warnings),
                      missing_information=[f"{n}: {s}" for n, s in sorted(missing.items())] + [f"{n}: failed" for n in failed])
    return res, thaw(details)
