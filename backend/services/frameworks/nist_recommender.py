"""
NistRecommender (nist_recommendation_rules_v1.0).

Deterministic organisational recommendations from a timeline's observed
patterns, its data gaps and the ATT&CK mapping statuses. Every
recommendation cites a verified entry of the curated NIST KB (nist_kb_v1.0)
and states its trigger. Recommendations are about the organisation's
controls, logging and procedures. They never recommend termination,
discipline, surveillance or automatic access changes, and nothing is executed:
the recommender returns data only. A build-time check rejects any action text
matching FORBIDDEN_ACTION_PATTERNS.
"""

from __future__ import annotations

import re

from backend.services.frameworks.contracts import FORBIDDEN_ACTION_PATTERNS, Recommendation
from backend.services.frameworks.nist_knowledge_base import NistKnowledgeBase, load_nist_kb
from backend.services.timeline.contracts import Timeline

RULES_VERSION = "nist_recommendation_rules_v1.0"
REF_CAP = 25
GAP_CODES_AUDIT = ("missing_logoff", "logoff_without_observed_logon", "missing_disconnect",
                   "disconnect_without_observed_connect", "ambiguous_pairing", "overlapping_connects")

RULES = {
    "REC-MEDIA-POLICY": {
        "entries": ("sp800_53r5:MP-7", "sp800_53r5:AC-20(2)"),
        "explanation": "Files were recorded as copied to removable media during an observed USB connection.",
        "action": "Review whether removable-media use on the computer(s) involved is permitted under the "
                  "organisation's media-use policy, using the organisation's own authorisation records.",
        "limitations": ("The records do not show which device was used or whether the use was authorised.",)},
    "REC-DEVICE-LOGGING": {
        "entries": ("sp800_53r5:AU-3", "sp800_53r5:AU-12", "sp800_53r5:CM-8", "csf2:PR.PS-04"),
        "explanation": "USB records in this data source carry no device identifier, so connect, disconnect and "
                       "copy events cannot be attributed to a specific device.",
        "action": "Extend device-control logging so connect, disconnect and copy records include a device "
                  "identifier (for example vendor, product and serial number) and the destination device of each "
                  "copy.",
        "limitations": ("A logging gap, not a finding about the employee.",)},
    "REC-AUDIT-COVERAGE": {
        "entries": ("sp800_53r5:AU-2", "sp800_53r5:AU-6", "csf2:DE.CM-09"),
        "explanation": "Some session or device records could not be paired (missing logoff/disconnect or records "
                       "without an observed start), which limits how reliably activity can be reconstructed.",
        "action": "Review logging coverage and retention for logon and device events so that sessions and device "
                  "connections can be paired reliably.",
        "limitations": ("The source documents that some logons are intentionally unrecorded; gaps are expected.",)},
    "REC-TIMESTAMPS": {
        "entries": ("sp800_53r5:AU-8", "csf2:PR.PS-04"),
        "explanation": "The source records carry no time zone, so ordering across systems and working-hour "
                       "classification rely on an assumption.",
        "action": "Record a time zone or UTC offset with every log record and keep system clocks synchronised.",
        "limitations": ("Applies to the data source as a whole.",)},
    "REC-DLP-COVERAGE": {
        "entries": ("sp800_53r5:SC-7(10)", "sp800_53r5:SI-4(4)", "csf2:DE.CM-09"),
        "explanation": "Device activity was followed or accompanied by web visits in the cloud-storage category or "
                       "by external email with attachments; the logs record visits and attachment counts but not "
                       "what, if anything, was transferred.",
        "action": "Review whether the organisation's approved data-loss-prevention controls cover web uploads and "
                  "email attachments for this kind of activity, within the organisation's monitoring policy.",
        "limitations": ("A coverage review, not evidence that data was transferred.",)},
    "REC-TRIAGE": {
        "entries": ("sp800_53r5:IR-4", "sp800_53r5:IR-4(6)", "sp800_53r5:PM-12", "csf2:RS.MA-02",
                    "sp800_61r3:RS.MA-02", "csf2:DE.AE-02"),
        "explanation": "The timeline contains a candidate ATT&CK reference or an open alert.",
        "action": "An authorised analyst should triage and validate the alert under the organisation's incident "
                  "response plan and insider threat program procedures before any conclusion is drawn; this "
                  "timeline is an input to that review, not a finding.",
        "limitations": ("Triage may well conclude that the activity was legitimate.",)},
    "REC-PRESERVE": {
        "entries": ("sp800_53r5:AU-9", "sp800_53r5:AU-11", "csf2:RS.AN-07", "sp800_61r3:RS.AN-07", "csf2:RS.AN-06",
                    "sp800_61r3:RS.AN-06"),
        "explanation": "If the alert is triaged, the source records behind this timeline are its evidence base.",
        "action": "Preserve the referenced source log records under the organisation's retention rules, record "
                  "this timeline's version identifiers, window and cutoff so the analysis can be reproduced, and "
                  "record the investigation actions taken.",
        "limitations": ("Preservation does not imply that an incident occurred.",)},
    "REC-CORRELATE": {
        "entries": ("sp800_53r5:AU-6(3)", "csf2:DE.AE-03"),
        "explanation": "The patterns join records from different log sources only by time.",
        "action": "Review the device, file, web and email records together and seek corroboration from other "
                  "authorised sources before treating any temporal association as meaningful.",
        "limitations": ("Temporal association is not causation.",)},
    "REC-FEATURE-MAPPING": {
        "entries": ("sp800_53r5:CA-7", "csf2:ID.IM-01"),
        "explanation": "Web categories come from a keyword rule on URLs that is known to be imperfect "
                       "(job-site, cloud-storage and after-hours web features did not fully match reference values).",
        "action": "Validate the URL-category and feature-mapping rules against the organisation's own "
                  "categorisation source before relying on web categories.",
        "limitations": ("Affects every web-category statement in this timeline.",)},
}
_FORBIDDEN = [re.compile(p, re.I) for p in FORBIDDEN_ACTION_PATTERNS]


def check_language(text: str) -> list[str]:
    return [p.pattern for p in _FORBIDDEN if p.search(text or "")]


class NistRecommender:
    def __init__(self, kb: NistKnowledgeBase | None = None):
        self.kb = kb or load_nist_kb()
        for rid, r in RULES.items():
            for e in r["entries"]:
                self.kb.get(e)                       # raises if not verified
            bad = check_language(r["action"]) + check_language(r["explanation"])
            if bad:
                raise ValueError(f"{rid} uses forbidden language: {bad}")

    def _emit(self, rid: str, trigger: dict) -> list[Recommendation]:
        r = RULES[rid]
        out = []
        for eid in r["entries"]:
            e = self.kb.get(eid)
            out.append(Recommendation(
                recommendation_id=rid, rule_version=RULES_VERSION, kb_version=self.kb.version, trigger=trigger,
                framework=e["framework"], framework_version=e["framework_version"], control_id=e["identifier"],
                official_text=e["official_text"], explanation=r["explanation"], organizational_action=r["action"],
                source_url=e["source_url"], limitations=tuple(r["limitations"])))
        return out

    def recommend(self, tl: Timeline, mappings: list, alert_open: bool = False) -> list[Recommendation]:
        pats = {pid: [p for p in tl.patterns if p.pattern_id == pid] for pid in ("P1", "P2", "P3", "P4", "P5")}
        refs = lambda ps: [x for p in ps for x in p.refs][:REF_CAP]  # noqa: E731
        item_warn = {w for i in tl.items for w in i.warnings}
        out: list[Recommendation] = []
        if pats["P1"]:
            out += self._emit("REC-MEDIA-POLICY", {"type": "evidence", "patterns": ["P1"], "codes": [],
                                                   "refs": refs(pats["P1"])})
        if any(i.kind in ("usb_window", "orphan_disconnect") for i in tl.items):
            out += self._emit("REC-DEVICE-LOGGING", {"type": "data_gap", "codes": ["device_identity_unknown"],
                                                     "patterns": [], "refs": []})
        gaps = sorted(item_warn & set(GAP_CODES_AUDIT))
        if gaps:
            out += self._emit("REC-AUDIT-COVERAGE", {"type": "data_gap", "codes": gaps, "patterns": [], "refs": []})
        if tl.items and "timezone_unknown" in tl.warnings:
            out += self._emit("REC-TIMESTAMPS", {"type": "data_gap", "codes": ["timezone_unknown"], "patterns": [],
                                                 "refs": []})
        if pats["P3"] or pats["P4"]:
            ps = pats["P3"] + pats["P4"]
            out += self._emit("REC-DLP-COVERAGE", {"type": "evidence", "patterns": sorted({p.pattern_id for p in ps}),
                                                   "codes": [], "refs": refs(ps)})
            out += self._emit("REC-CORRELATE", {"type": "evidence", "patterns": sorted({p.pattern_id for p in ps}),
                                                "codes": [], "refs": refs(ps)})
        cand = [m for m in mappings if m.status == "candidate_mapping"]
        if cand or alert_open:
            codes = [f"candidate:{m.technique_id}" for m in cand] + (["alert_open"] if alert_open else [])
            trig = {"type": "evidence", "patterns": sorted({p for m in cand for p in m.supporting_patterns}),
                    "codes": codes, "refs": [r for m in cand for r in m.event_refs][:REF_CAP]}
            out += self._emit("REC-TRIAGE", trig)
            out += self._emit("REC-PRESERVE", trig)
        if "imperfect_url_categories" in tl.warnings:
            out += self._emit("REC-FEATURE-MAPPING", {"type": "data_gap", "codes": ["imperfect_url_categories"],
                                                      "patterns": [], "refs": []})
        return out
