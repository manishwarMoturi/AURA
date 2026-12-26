"""
Deterministic template "provider": always available, never fails, makes no
network call. It renders the same structured output an LLM must produce,
directly from the sanitized evidence, so it passes the same grounding checks.
"""

from __future__ import annotations

from backend.services.llm.contracts import (AgentNarrative, CaseKeyPoint, CaseSummary, LLMRequest, LLMTask,
                                            NarrativeClaim)

TEMPLATE_VERSION = "template_v1.2"   # v1.1: notable increases only; v1.2: consensus completeness wording
AGENT_TITLES = {"behavior": "Logon and web behaviour", "device": "Removable-device activity",
                "communication": "Email communication", "file_access": "Removable-media file activity"}


def fmt(x) -> str:
    x = float(x)
    return str(int(x)) if x.is_integer() else f"{x:.2f}".rstrip("0").rstrip(".")


def _cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def _claim_for(f: dict) -> NarrativeClaim:
    lab = f["label"]
    if f.get("personal_median") is not None and f.get("direction") in ("increase", "decrease", "none"):
        rel = {"increase": "above", "decrease": "below", "none": "in line with"}[f["direction"]]
        hist = f" over {fmt(f['history_days'])} prior days" if f.get("history_days") is not None else ""
        text = f"{_cap(lab)}: {fmt(f['value'])} today, {rel} a personal median of {fmt(f['personal_median'])}{hist}."
        if f["direction"] == "none":
            text = (f"{_cap(lab)}: {fmt(f['value'])} today, in line with a personal median of "
                    f"{fmt(f['personal_median'])}{hist}.")
        return NarrativeClaim(text=text, metric=f["metric"], value=f["value"], comparison="vs_personal_median",
                              direction=f["direction"], evidence=[f["id"]])
    return NarrativeClaim(text=f"{_cap(lab)}: {fmt(f['value'])} recorded today.", metric=f["metric"],
                          value=f["value"], comparison="absolute", direction="not_compared", evidence=[f["id"]])


def _gap_text(g: dict) -> str:
    code = g["code"]
    if code == "stream_missing":
        return f"The {g.get('stream') or g.get('agent', '').replace('_', ' ')} activity stream was not observed for this day."
    if code == "no_personal_baseline":
        what = g.get("metric", "this activity").replace("_", " ")
        return f"There is not yet enough personal history to compare {what} with a baseline."
    if code == "imperfect_feature_mapping":
        return f"The {g.get('metric', 'web').replace('_', ' ')} feature mapping is only partially verified."
    if code == "agent_failed":
        return f"The {g.get('agent', 'agent').replace('_', ' ')} analysis did not complete."
    if code == "not_scored_by_model":
        return "The day was not scored by the model."
    return "Reviewed-incident context is not available."


def _notable_increase(f: dict) -> bool:
    """Same rule as the agents' deterministic finding: a notable increase vs own history."""
    return bool(f.get("notable")) and f.get("direction") == "increase" and f.get("personal_median") is not None


def _rank(facts):
    order = {"deviation": 0, "feature": 1, "evidence_count": 2, "extension_class": 3, "shap": 4}
    return sorted(facts, key=lambda f: (not _notable_increase(f), order[f["kind"]]))


def render_agent(payload: dict) -> AgentNarrative:
    facts = [f for f in payload.get("facts", []) if f["kind"] != "shap"]
    chosen = _rank(facts)[:4]
    claims = [_claim_for(f) for f in chosen]
    changed = [f for f in facts if _notable_increase(f)]
    title = AGENT_TITLES[payload["agent"]]
    if payload["status"] != "ok":
        summary = f"{title}: findings are limited ({payload['status'].replace('_', ' ')})."
    elif changed:
        n = len(changed)
        allowed = {fmt(v) for f in facts for v in (f.get("value"), f.get("personal_median"), f.get("history_days"),
                                                   f.get("window_days")) if v is not None}
        count = f"{n} measure(s) are" if str(n) in allowed else ("One measure is" if n == 1 else "Several measures are")
        summary = (f"{title}: {count} notably higher than this employee's own history. "
                   "These are statistical observations for human review, not conclusions about intent.")
    else:
        summary = f"{title}: no measure differs notably from this employee's own history."
    gaps = [_gap_text(g) for g in payload.get("data_gaps", [])][:5]
    return AgentNarrative(summary=summary, claims=claims, data_gaps=gaps)


def render_case(payload: dict) -> CaseSummary:
    points = []
    for a in payload["agents"]:
        changed = [f for f in a["facts"] if _notable_increase(f)]
        if a["status"] == "ok" and changed:
            f = changed[0]
            points.append(CaseKeyPoint(agent=a["agent"], text=_claim_for(f).text, evidence=[f["id"]]))
    doms = payload["consensus"].get("domains_with_findings", [])
    completeness = payload["consensus"].get("completeness", "complete")
    if completeness in ("not_assessed", "failed"):
        summary = ("No agent could assess this day (insufficient personal history, missing data or failure), so no "
                   "finding is made either way. This is decision support for an analyst, not a finding about the "
                   "employee.")
    elif doms:
        summary = ("Notable differences from personal history were found in: " + ", ".join(doms)
                   + ". Agent agreement on shared evidence is not independent corroboration. "
                     "This is decision support for an analyst, not a finding about the employee.")
    else:
        summary = ("No assessing agent found activity that differs notably from this employee's own history"
                   + (" (some agents could not assess this day)" if completeness == "incomplete" else "") + ". "
                   "This is decision support for an analyst, not a finding about the employee.")
    gaps = []
    for a in payload["agents"]:
        gaps += [_gap_text({**g, "agent": a["agent"]}) for g in a.get("data_gaps", [])]
    for a in payload["consensus"].get("failed_agents", []):
        gaps.append(_gap_text({"code": "agent_failed", "agent": a}))
    return CaseSummary(summary=summary, key_points=points[:8], data_gaps=list(dict.fromkeys(gaps))[:6])


def render(request: LLMRequest):
    p = request.sanitized.payload
    if request.task == LLMTask.INVESTIGATION_SUMMARY:
        from backend.services.frameworks.narrative import render_investigation   # lazy: avoids import cycle
        return render_investigation(p)
    return render_agent(p) if request.task == LLMTask.AGENT_NARRATIVE else render_case(p)
