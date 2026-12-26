"""
Grounding and claim validation for every narrative (LLM or template).

A narrative passes only if every statement is supported by the sanitized
evidence it was given:
  * cited evidence handles exist (and belong to the right agent in case summaries);
  * claim metric = cited fact metric; claim value = fact value (within rounding);
  * comparison direction matches the fact; a personal comparison needs a baseline;
  * every number in any text (claims, summary, key points, data gaps) appears in
    the cited / available evidence;
  * no contradictions ("no USB activity" when usb_connect > 0; "increase" when the
    fact says decrease);
  * data-gap statements refer to gaps that actually exist;
  * no intent/guilt language, no employment or disciplinary recommendation, no
    invented score / probability / confidence / percentage;
  * no leaked identifier (same pattern scan as the sanitizer).
Failure => the router rejects the output and falls back.
"""

from __future__ import annotations

import re

from pydantic import BaseModel

from backend.services.llm.contracts import AgentNarrative, CaseSummary
from backend.services.llm.sanitizer import METRIC_LABELS, scan_text

GROUNDING_VERSION = "grounding_v1.1"   # v1.1: change wording needs a notable increase

FORBIDDEN = {
    "intent_or_guilt": re.compile(
        r"(?i)\b(malicious(ly)?|maliciously|steal(s|ing)?|stole|stolen|theft|thief|exfiltrat\w*|guilt\w*|criminal|"
        r"fraud\w*|sabotag\w*|wrongdoing|culprit|perpetrat\w*|betray\w*|insider threat\b|bad actor|nefarious|"
        r"intend\w*|intent(ion)? to|deliberately|on purpose|planning to|attempt(ed|ing)? to (steal|leak|hide)|"
        r"leak(ed|ing)? (data|files|information)|cover(ing)? (up|tracks)|suspect(ed)? of|is lying|dishonest)\b"),
    "employment_action": re.compile(
        r"(?i)\b(fire[ds]?|firing|terminat\w*|dismiss\w*|suspend\w*|suspension|disciplin\w*|demot\w*|"
        r"revoke (his|her|their) access|lay ?off|let go|hr action|report (him|her|them) to|legal action|prosecut\w*|"
        r"warning letter|probation|should be (removed|punished|investigated by police))\b"),
    "invented_score": re.compile(
        r"(?i)(\d+(\.\d+)?\s*%|\bpercent\b|\bprobability\b|\blikelihood\b|\bconfidence\b|\brisk score\b|"
        r"\bscore of\b|\b(high|low|medium|critical) risk\b|\brisk (level|band|rating)\b|\bodds\b|\bchance of\b)"),
    "certainty_overreach": re.compile(
        r"(?i)\b(confirm(s|ed)?|prov(es|ed|en)|definitely|certainly|undoubtedly|clear evidence|conclusive\w*)\b"),
}

NUM_RX = re.compile(r"(?<![A-Za-z_])-?\d+(?:\.\d+)?")
HANDLE_RX = re.compile(r"\b[ED]-?\d+\b")
INCREASE_RX = re.compile(r"(?i)\b(increase[sd]?|higher|more than|above|rose|spike[sd]?|jump(ed)?|elevated|up from)\b")
DECREASE_RX = re.compile(r"(?i)\b(decrease[sd]?|lower|fewer|less than|below|dropp?ed|down from|reduced)\b")
NONE_RX = re.compile(r"(?i)\b(no|zero|none|without|never)\b")

TOL_ABS = 0.051


def _close(a: float, b: float) -> bool:
    return abs(a - b) <= max(TOL_ABS, 0.01 * abs(b))


def _numbers(text: str) -> list[float]:
    text = HANDLE_RX.sub(" ", text or "")
    return [float(x) for x in NUM_RX.findall(text)]


def _fact_numbers(f: dict) -> set:
    vals = set()
    for k in ("value", "personal_median", "window_days", "history_days", "z", "shap"):
        if f.get(k) is not None:
            v = float(f[k])
            vals |= {v, round(v, 1), round(v, 2), float(round(v))} if k in ("z", "shap") else {v}
    if f.get("value") is not None and f.get("personal_median") is not None:   # difference vs median
        vals.add(abs(float(f["value"]) - float(f["personal_median"])))
    return vals


def _unsupported_numbers(text: str, allowed: set) -> list[float]:
    return [n for n in _numbers(text) if not any(_close(n, a) for a in allowed)]


def _keywords(metric: str) -> list[str]:
    lab = METRIC_LABELS.get(metric, metric).lower()
    words = {lab, metric.replace("_", " ")}
    return [w for w in words if w]


def _contradictions(text: str, facts: list[dict]) -> list[str]:
    out = []
    low = (text or "").lower()
    for f in facts:
        for kw in _keywords(f["metric"]):
            for m in re.finditer(re.escape(kw), low):
                window = low[max(0, m.start() - 30): m.end() + 5]
                if NONE_RX.search(window) and float(f.get("value", 0)) > 0:
                    out.append(f"says no {kw} but {f['id']} shows {f['value']}")
    return out


def _forbidden(text: str) -> list[str]:
    return [name for name, rx in FORBIDDEN.items() if rx.search(text or "")]


def _facts_of(payload: dict) -> dict:
    if payload.get("task") == "case_summary":
        return {f["id"]: {**f, "_agent": a["agent"]} for a in payload["agents"] for f in a["facts"]}
    return {f["id"]: f for f in payload.get("facts", [])}


def _gaps_of(payload: dict) -> list[dict]:
    if payload.get("task") == "case_summary":
        g = [x for a in payload["agents"] for x in a.get("data_gaps", [])]
        g += [{"code": "agent_failed", "agent": a} for a in payload["consensus"].get("failed_agents", [])]
        g += [{"code": "stream_missing", "agent": a} for a in payload["consensus"].get("missing_agents", [])]
        return g
    return payload.get("data_gaps", [])


def _gap_supported(text: str, gaps: list[dict]) -> bool:
    low = (text or "").lower()
    for g in gaps:
        terms = [g.get("stream"), g.get("agent"), (g.get("agent") or "").replace("_", " ")]
        if g.get("metric"):
            terms += _keywords(g["metric"])
        if g["code"] == "imperfect_feature_mapping":
            terms += ["mapping", "partially verified", "imperfect"]
        if g["code"] == "no_personal_baseline":
            terms += ["baseline", "history"]
        if g["code"] == "not_scored_by_model":
            terms += ["not scored", "model"]
        if any(t and t.lower() in low for t in terms):
            return True
    return False


def _check_texts(texts: list[str], allowed_nums: set, facts: list[dict]) -> list[dict]:
    v = []
    for t in texts:
        for name in _forbidden(t):
            v.append({"rule": name, "text": t[:120]})
        for name in scan_text(t):
            v.append({"rule": f"leak:{name}", "text": t[:120]})
        bad = _unsupported_numbers(t, allowed_nums)
        if bad:
            v.append({"rule": "unsupported_number", "numbers": bad[:5], "text": t[:120]})
        for c in _contradictions(t, facts):
            v.append({"rule": "contradiction", "detail": c})
    return v


def validate_agent_narrative(out: AgentNarrative, payload: dict) -> dict:
    facts = _facts_of(payload)
    gaps = _gaps_of(payload)
    v = []
    all_nums = set().union(*(_fact_numbers(f) for f in facts.values())) if facts else set()
    for i, c in enumerate(out.claims):
        cited = [facts.get(h) for h in c.evidence]
        if any(x is None for x in cited):
            v.append({"rule": "unknown_evidence", "claim": i, "evidence": c.evidence})
            continue
        same = [f for f in cited if f["metric"] == c.metric]
        if not same:
            v.append({"rule": "metric_mismatch", "claim": i, "metric": c.metric})
            continue
        f = same[0]
        if not _close(float(c.value), float(f["value"])):
            v.append({"rule": "value_mismatch", "claim": i, "claimed": c.value, "evidence_value": f["value"]})
        if c.comparison == "vs_personal_median":
            if f.get("personal_median") is None:
                v.append({"rule": "baseline_unavailable", "claim": i, "metric": c.metric})
            elif c.direction != f.get("direction"):
                v.append({"rule": "direction_mismatch", "claim": i, "claimed": c.direction,
                          "evidence_direction": f.get("direction")})
        elif c.direction not in ("not_compared", f.get("direction")):
            v.append({"rule": "direction_mismatch", "claim": i, "claimed": c.direction})
        if INCREASE_RX.search(c.text) and f.get("direction") in ("decrease", "none"):
            v.append({"rule": "contradiction", "detail": f"claim {i} says increase; evidence direction "
                                                         f"{f.get('direction')}"})
        if DECREASE_RX.search(c.text) and f.get("direction") in ("increase", "none"):
            v.append({"rule": "contradiction", "detail": f"claim {i} says decrease; evidence direction "
                                                         f"{f.get('direction')}"})
        if INCREASE_RX.search(c.text) or DECREASE_RX.search(c.text):
            if f.get("personal_median") is None:
                v.append({"rule": "baseline_unavailable", "claim": i, "detail": "comparison wording without baseline"})
        v += _check_texts([c.text], set().union(*(_fact_numbers(x) for x in cited)), list(facts.values()))
    v += _check_texts([out.summary], all_nums, list(facts.values()))
    if (INCREASE_RX.search(out.summary) or DECREASE_RX.search(out.summary)) and not any(
            f.get("direction") in ("increase", "decrease") for f in facts.values()):
        v.append({"rule": "contradiction", "detail": "summary describes a change but no fact shows one"})
    if INCREASE_RX.search(out.summary) and not any(f.get("notable") and f.get("direction") == "increase"
                                                   for f in facts.values()):
        v.append({"rule": "overstated_change", "detail": "summary describes an increase but no fact is a notable "
                                                         "increase (the deterministic finding reports none)"})
    for g in out.data_gaps:
        v += _check_texts([g], all_nums, list(facts.values()))
        if not _gap_supported(g, gaps):
            v.append({"rule": "unsupported_data_gap", "text": g[:120]})
    return {"passed": not v, "violations": v, "version": GROUNDING_VERSION}


def validate_case_summary(out: CaseSummary, payload: dict) -> dict:
    facts = _facts_of(payload)
    gaps = _gaps_of(payload)
    ok_agents = {a["agent"] for a in payload["agents"]}
    v = []
    all_nums = set().union(*(_fact_numbers(f) for f in facts.values())) if facts else set()
    for i, kp in enumerate(out.key_points):
        if kp.agent not in ok_agents:
            v.append({"rule": "unknown_agent", "point": i, "agent": kp.agent})
            continue
        cited = [facts.get(h) for h in kp.evidence]
        if any(x is None for x in cited):
            v.append({"rule": "unknown_evidence", "point": i})
            continue
        if any(f["_agent"] != kp.agent for f in cited):
            v.append({"rule": "evidence_agent_mismatch", "point": i})
        v += _check_texts([kp.text], set().union(*(_fact_numbers(x) for x in cited)), cited)
        for f in cited:
            if INCREASE_RX.search(kp.text) and f.get("direction") in ("decrease", "none") and len(cited) == 1:
                v.append({"rule": "contradiction", "point": i})
    v += _check_texts([out.summary], all_nums, list(facts.values()))
    for g in out.data_gaps:
        v += _check_texts([g], all_nums, list(facts.values()))
        if not _gap_supported(g, gaps):
            v.append({"rule": "unsupported_data_gap", "text": g[:120]})
    return {"passed": not v, "violations": v, "version": GROUNDING_VERSION}


def validate(out: BaseModel, payload: dict) -> dict:
    if isinstance(out, AgentNarrative):
        return validate_agent_narrative(out, payload)
    if isinstance(out, CaseSummary):
        return validate_case_summary(out, payload)
    from backend.services.llm.contracts import InvestigationSummary
    if isinstance(out, InvestigationSummary):
        from backend.services.frameworks.grounding import validate_investigation_summary
        return validate_investigation_summary(out, payload)
    return {"passed": False, "violations": [{"rule": "unknown_output_type"}], "version": GROUNDING_VERSION}
