"""
Grounding for investigation summaries (framework_grounding_v1.2).

Applied to every InvestigationSummary, whether it came from the template, a
cache or an external provider. Checks:
  handles        every S#/M#/R# cited (in refs or text) exists in the payload
  identifiers    every ATT&CK technique id and NIST control/outcome id in the text
                 is one of the payload's (no new mappings or recommendations)
  status         a technique mentioned as a candidate must have status candidate_mapping;
                 a no_mapping technique may only be mentioned as not mapped
  numbers        every number is a payload number (counts, relative hours, window days)
  order          "before/after/then/followed by" between two patterns matches their times
  gaps           each data-gap sentence corresponds to a payload gap
  language       Phase 7a forbidden rules (intent/guilt, employment action, invented
                 scores, certainty overreach), Phase 8 forbidden action patterns, and the
                 sanitizer leak scan (no names, URLs, domains, addresses, dates, ids)
"""

from __future__ import annotations

import re

from backend.services.frameworks.contracts import FORBIDDEN_ACTION_PATTERNS
from backend.services.llm.grounding import _forbidden
from backend.services.llm.sanitizer import scan_text

GROUNDING_VERSION = "framework_grounding_v1.2"
SENTENCE_RX = re.compile(r"(?<=[.;!?])\s+")
HANDLE_RX = re.compile(r"\b[SMR]\d+\b")
TECH_RX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CONTROL_RX = re.compile(r"\b(?:[A-Z]{2}-\d{1,2}(?:\(\d{1,2}\))?|(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2})(?![\w(])")
NUM_RX = re.compile(r"(?<![A-Za-z_.\-(])-?\d+(?:\.\d+)?(?![\w)])")
ORDER_RX = re.compile(r"(?i)\b(before|after|then|followed by|preceded by|earlier than|later than)\b")
CANDIDATE_RX = re.compile(r"(?i)\bcandidate\b")
NEGATION_RX = re.compile(r"(?i)\b(not|no|without|isn't|is not|was not)\b")
_ACTION = [re.compile(p, re.I) for p in FORBIDDEN_ACTION_PATTERNS]


def _allowed_numbers(p: dict) -> set:
    nums = {float(p["window_days_before"]), float(p["window_days_after"])}
    for x in p.get("patterns", []):
        nums |= {float(x["start_h"]), float(x["end_h"]), float(x["n_items"])}
    nums.add(float(len(p.get("patterns", []))))
    nums.add(float(len(p.get("mappings", []))))
    nums.add(float(sum(1 for m in p.get("mappings", []) if m["status"] == "candidate_mapping")))
    nums.add(float(len(p.get("recommendations", []))))
    return nums


def _strip_ids(text: str) -> str:
    text = TECH_RX.sub(" ", text)
    text = CONTROL_RX.sub(" ", text)
    return HANDLE_RX.sub(" ", text)


def _numbers_ok(text: str, allowed: set) -> list[float]:
    bad = []
    for m in NUM_RX.finditer(_strip_ids(text)):
        v = float(m.group())
        if not any(abs(v - a) <= 0.011 for a in allowed):
            bad.append(v)
    return bad


def validate_investigation_summary(out, payload: dict) -> dict:
    v = []
    handles = {x["id"] for k in ("patterns", "mappings", "recommendations") for x in payload.get(k, [])}
    techs = {m["technique_id"]: m for m in payload.get("mappings", [])}
    controls = {r["control_id"] for r in payload.get("recommendations", [])}
    starts = {x["id"]: x["start_h"] for x in payload.get("patterns", [])}
    allowed = _allowed_numbers(payload)
    texts = [out.summary] + [k.text for k in out.key_points] + list(out.data_gaps)
    for kp in out.key_points:
        for h in kp.refs:
            if h not in handles:
                v.append({"rule": "unknown_handle", "handle": h})
    for t in texts:
        for h in HANDLE_RX.findall(t):
            if h not in handles:
                v.append({"rule": "unknown_handle", "handle": h})
        # status wording is judged per sentence: a negation elsewhere in the text must not excuse
        # "Txxxx is a candidate" for a technique that is only context or not mapped (v1.1 fix)
        for sent in SENTENCE_RX.split(t):
            for tid in TECH_RX.findall(sent):
                m = techs.get(tid)
                if m is None:
                    v.append({"rule": "unsupported_technique", "technique_id": tid})
                    continue
                if CANDIDATE_RX.search(sent) and m["status"] != "candidate_mapping" and not NEGATION_RX.search(sent):
                    v.append({"rule": "status_overstated", "technique_id": tid, "status": m["status"]})
                if m["status"] == "no_mapping" and not re.search(r"(?i)\bnot mapped\b|\bno mapping\b|\bnot\b", sent):
                    v.append({"rule": "no_mapping_presented_as_finding", "technique_id": tid})
        for cid in CONTROL_RX.findall(t):
            if cid not in controls:
                v.append({"rule": "unsupported_control", "control_id": cid})
        bad = _numbers_ok(t, allowed)
        if bad:
            v.append({"rule": "unsupported_number", "numbers": bad[:5], "text": t[:120]})
        for name in _forbidden(t):
            v.append({"rule": name, "text": t[:120]})
        for rx in _ACTION:
            if rx.search(t):
                v.append({"rule": "forbidden_action", "pattern": rx.pattern})
        for name in scan_text(t):
            v.append({"rule": f"leak:{name}", "text": t[:120]})
        # sequence order between two cited patterns
        hs = [h for h in HANDLE_RX.findall(t) if h in starts]
        mo = ORDER_RX.search(t)
        if len(hs) >= 2 and mo:
            a, b = hs[0], hs[1]
            word = mo.group(1).lower()
            if starts[a] == starts[b]:
                # equal recorded times: no order may be claimed in either direction (v1.2)
                v.append({"rule": "sequence_order", "handles": [a, b], "word": mo.group(1).lower(),
                          "reason": "equal_timestamps"})
                continue
            first_is_earlier = starts[a] < starts[b]
            claims_first_earlier = word in ("before", "then", "followed by", "earlier than")
            if word in ("after", "preceded by", "later than"):
                claims_first_earlier = False
            if claims_first_earlier != first_is_earlier:
                v.append({"rule": "sequence_order", "handles": [a, b], "word": word})
    gap_codes = {g["code"] for g in payload.get("data_gaps", [])}
    from backend.services.frameworks.narrative import GAP_TEXT
    known = {GAP_TEXT[c].lower().rstrip("."): c for c in gap_codes if c in GAP_TEXT}
    for g in out.data_gaps:
        if not any(k in g.lower() for k in known):
            v.append({"rule": "unsupported_data_gap", "text": g[:120]})
    return {"passed": not v, "violations": v, "version": GROUNDING_VERSION}
